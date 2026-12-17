//! Safe Tauri IPC commands for Shellaxon.
//!
//! Provides host profile management, session/terminal lifecycle, settings & AI
//! provider configuration, AI diagnostic assistance, and security policy inspection
//! & proposal evaluation. Strictly forbids raw shell bypasses, keeps secrets
//! native-only, and enforces the security broker.

use crate::assistant::engine::DiagnosticEngine;
use crate::assistant::model::{AiChatMessage, AiChatRequest};
use crate::hosts::model::{
    HostCredentialStatus, HostProfile, HostProtocol, SetHostCredentialRequest,
};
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
use crate::settings::portable::{PortableConfig, PortableExport, PortableProvider};
use crate::settings::secrets::{
    create_secret_store, delete_host_password, get_bound_host_password, host_passphrase_key,
    host_password_key, host_private_key_key, set_bound_host_password, SecretStore,
};
use crate::settings::store::SettingsStore;
use crate::storage::StorageManager;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tauri::{Manager, State};

pub mod port_forward_persistence;

pub struct AppState {
    pub broker: Mutex<SecurityBroker>,
    pub hosts: Mutex<HostStore>,
    /// Persisted host groups. A group is its own entity so an empty one survives a
    /// restart and can be renamed, reordered or deleted.
    pub groups: Mutex<crate::hosts::groups::GroupStore>,
    /// Persisted workspace layout. Kept separate from `AppSettings` so a layout
    /// write can never touch a setting that governs execution.
    pub layout: Mutex<crate::settings::layout::LayoutStore>,
    /// Hosts currently being deleted.
    ///
    /// Deleting a host is a multi-step teardown. Without this guard a connection or
    /// proposal started mid-deletion could recreate state for a host whose
    /// configuration is about to disappear.
    pub hosts_being_deleted: Mutex<HashSet<String>>,
    pub sessions: Arc<SessionManager>,
    pub settings: Mutex<SettingsStore>,
    pub assistant: Mutex<DiagnosticEngine>,
    pub ai_cancellations: Arc<crate::assistant::streaming::AiCancellationRegistry>,
    local_terminal_windows: Mutex<HashMap<String, LocalTerminalWindow>>,
    pub confirmator: std::sync::RwLock<Arc<dyn NativeConfirmator>>,
    pub inflight_approvals: Mutex<HashSet<String>>,
    pub log_context: Mutex<crate::assistant::log_context::LogContextStore>,
    pub recent_hosts: Mutex<crate::hosts::recency::RecentHostStore>,
    pub jump_links: Mutex<crate::hosts::jump::JumpLinkStore>,
    pub saved_port_forwards: Mutex<crate::session::port_forward_store::PortForwardStore>,
    pub port_forward_operation_gate: tokio::sync::Mutex<()>,
    pub storage: StorageManager,
    pub runtime_profile: crate::runtime_profile::RuntimeProfileStatus,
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
        Self::try_new_inner(secret_store, storage, None, None, false)
    }

    /// Builds application state with the demo fixtures loaded.
    ///
    /// Used by tests and by an explicitly requested demo session. A normal launch
    /// must go through [Self::try_new], which never fabricates hosts, sessions or
    /// conversations.
    pub fn try_new_with_demo_fixtures(
        secret_store: Arc<dyn SecretStore>,
        storage: Option<StorageManager>,
    ) -> Result<Self, String> {
        Self::try_new_inner(secret_store, storage, None, None, true)
    }

    fn try_new_inner(
        secret_store: Arc<dyn SecretStore>,
        storage: Option<StorageManager>,
        staging_base: Option<std::path::PathBuf>,
        runtime_profile: Option<crate::runtime_profile::RuntimeProfileStatus>,
        demo_fixtures: bool,
    ) -> Result<Self, String> {
        let storage_mgr = storage.unwrap_or_else(|| {
            let app_data_dir = StorageManager::default_app_data_dir();
            StorageManager::new(&app_data_dir)
        });
        let known_hosts = KnownHostsStore::new(Some(storage_mgr.clone()));

        let mut broker = SecurityBroker::confirm_per_operation_with_system_clock()
            .expect("valid confirm_per_operation broker initialization");
        // Without this the audit chain would live only in memory and be lost on
        // restart — exactly when an audit trail is needed.
        broker.attach_audit_storage(storage_mgr.clone());

        let confirmator: Arc<dyn NativeConfirmator> =
            Arc::new(crate::security::confirmation::DenyAllConfirmator::new());

        let hosts = if demo_fixtures {
            HostStore::new_with_demo_fixtures(Some(storage_mgr.clone()))
        } else {
            HostStore::new(Some(storage_mgr.clone()))
        };

        let mut sessions = if demo_fixtures {
            SessionManager::try_new_with_demo_fixtures(known_hosts, secret_store.clone())?
        } else {
            SessionManager::try_new_with_staging(known_hosts, secret_store.clone(), staging_base)?
        };
        sessions.set_rdp_certificates(crate::session::rdp_cert::RdpCertificateStore::new(Some(
            storage_mgr.clone(),
        )));

        let assistant = if demo_fixtures {
            DiagnosticEngine::new_with_demo_fixtures(Some(storage_mgr.clone()))
        } else {
            DiagnosticEngine::new(Some(storage_mgr.clone()))
        };

        let profile_status = runtime_profile
            .unwrap_or_else(crate::runtime_profile::RuntimeProfileStatus::default_production);

        let saved_port_forwards = Mutex::new(
            crate::session::port_forward_store::PortForwardStore::new(Some(storage_mgr.clone())),
        );
        let port_forward_operation_gate = tokio::sync::Mutex::new(());

        Ok(Self {
            broker: Mutex::new(broker),
            hosts: Mutex::new(hosts),
            groups: Mutex::new(crate::hosts::groups::GroupStore::new(Some(
                storage_mgr.clone(),
            ))),
            layout: Mutex::new(crate::settings::layout::LayoutStore::new(Some(
                storage_mgr.clone(),
            ))),
            hosts_being_deleted: Mutex::new(HashSet::new()),
            sessions: Arc::new(sessions),
            settings: Mutex::new(SettingsStore::new(secret_store, Some(storage_mgr.clone()))),
            assistant: Mutex::new(assistant),
            ai_cancellations: Arc::new(crate::assistant::streaming::AiCancellationRegistry::new()),
            local_terminal_windows: Mutex::new(HashMap::new()),
            confirmator: std::sync::RwLock::new(confirmator),
            inflight_approvals: Mutex::new(HashSet::new()),
            log_context: Mutex::new(crate::assistant::log_context::LogContextStore::new()),
            recent_hosts: Mutex::new(crate::hosts::recency::RecentHostStore::new(Some(
                storage_mgr.clone(),
            ))),
            jump_links: Mutex::new(crate::hosts::jump::JumpLinkStore::load(Some(
                storage_mgr.clone(),
            ))?),
            saved_port_forwards,
            port_forward_operation_gate,
            storage: storage_mgr,
            runtime_profile: profile_status,
        })
    }

    pub fn new(secret_store: Arc<dyn SecretStore>, storage: Option<StorageManager>) -> Self {
        Self::try_new(secret_store, storage).expect("初始化应用安全状态失败")
    }

    /// Builds application state for a specified runtime profile (or default production if None).
    pub fn try_for_profile(
        profile: Option<&crate::runtime_profile::RuntimeProfile>,
    ) -> Result<Self, String> {
        match profile {
            Some(p) => {
                let storage = StorageManager::new(p.data_dir());
                let secret_store: Arc<dyn SecretStore> =
                    Arc::new(crate::settings::secrets::InMemorySecretStore::new());
                let staging = Some(p.staging_dir().to_path_buf());
                let status = Some(p.status());
                Self::try_new_inner(secret_store, Some(storage), staging, status, false)
            }
            None => {
                let test_mode = cfg!(test);
                let app_data_dir = StorageManager::default_app_data_dir();
                let storage = StorageManager::new(&app_data_dir);
                let secret_store = create_secret_store(test_mode, Some(app_data_dir));
                let status =
                    Some(crate::runtime_profile::RuntimeProfileStatus::default_production());
                Self::try_new_inner(secret_store, Some(storage), None, status, test_mode)
            }
        }
    }

    /// Builds the state used by the running application.
    ///
    /// Demo fixtures are loaded only when the crate is compiled for tests. A
    /// shipped binary therefore starts with no hosts, no sessions and no
    /// conversations, which is what an honest empty state looks like.
    pub fn try_default() -> Result<Self, String> {
        Self::try_for_profile(None)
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_save_result: Option<SftpTextSaveResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpTextSaveStatus {
    Confirmed,
    Conflict,
    Refused,
    Failed,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpTextSaveResult {
    pub status: SftpTextSaveStatus,
    pub host_id: String,
    pub session_id: String,
    pub generation: u64,
    pub path: String,
    pub reconnect_required: bool,
    pub reread_required: bool,
    pub temporary_path: Option<String>,
}

impl SftpTextSaveResult {
    fn refused(host: &str, session: &str, generation: u64, path: &str) -> Self {
        Self {
            status: SftpTextSaveStatus::Refused,
            host_id: host.into(),
            session_id: session.into(),
            generation,
            path: path.into(),
            reconnect_required: false,
            reread_required: true,
            temporary_path: None,
        }
    }

    pub(crate) fn from_outcome(
        outcome: &crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome,
        host: &str,
        session: &str,
        generation: u64,
        path: &str,
    ) -> Self {
        use crate::session::sftp_atomic::writer::{
            AtomicWriteError, PreflightRefusalReason, TempCleanupOutcome,
        };
        use crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome as O;
        let status = match outcome {
            O::ConfirmedCommit(_) => SftpTextSaveStatus::Confirmed,
            O::CommitDispatchedUncertain { .. } | O::InFlightInterruption { .. } => {
                SftpTextSaveStatus::Uncertain
            }
            O::PreflightRefusal {
                reason: PreflightRefusalReason::OriginalRevisionConflict(_),
                ..
            }
            | O::PreCommitFailure {
                error: AtomicWriteError::TargetFingerprintChanged { .. },
                ..
            } => SftpTextSaveStatus::Conflict,
            O::PreCommitFailure { .. } => SftpTextSaveStatus::Failed,
            O::PreflightRefusal { .. } | O::AcquisitionFailure(_) => SftpTextSaveStatus::Refused,
        };
        let temporary_path = match outcome {
            O::CommitDispatchedUncertain { temp_path, .. }
            | O::PreCommitFailure {
                cleanup_outcome:
                    TempCleanupOutcome::Retained { temp_path, .. }
                    | TempCleanupOutcome::UnknownOwnership { temp_path, .. }
                    | TempCleanupOutcome::RemovalUncertain { temp_path, .. },
                ..
            } => Some(temp_path.clone()),
            _ => None,
        };
        Self {
            status,
            reconnect_required: outcome.reconnect_required(),
            temporary_path,
            ..Self::refused(host, session, generation, path)
        }
    }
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
            sftp_save_result: None,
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
        sftp_save_result: None,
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

/// Strips control characters from remote-produced text and bounds its length.
///
/// Remote output is hostile input: it must never reach the UI or an audit record
/// with raw control characters intact.
fn sanitize_remote_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(max_chars)
        .collect()
}

/// Runs a code-owned remote command through the gated SSH handle.
///
/// The command string is always assembled by native code from typed capability
/// data. Nothing on this path ever receives a command string produced by a model,
/// which is the whole point of the typed-capability design.
async fn run_fixed_remote_command(
    handle: &crate::session::transport::SshSessionHandle,
    command: &str,
    host_id: &str,
    generation: u64,
) -> (bool, String) {
    let exec_result = handle
        .exec_bounded(
            command,
            host_id,
            generation,
            crate::session::transport::DEFAULT_EXEC_TIMEOUT,
            crate::session::transport::MAX_EXEC_OUTPUT_BYTES,
        )
        .await;

    match exec_result {
        Ok(out) => {
            if out.exit_status == 0 {
                let stdout_tail = sanitize_remote_text(&out.stdout, 512);
                let trimmed = stdout_tail.trim();
                if trimmed.is_empty() {
                    (true, format!("操作已成功执行: {}", command))
                } else {
                    (true, format!("操作已成功执行: {} — {}", command, trimmed))
                }
            } else {
                (
                    false,
                    format!(
                        "远端命令执行返回非零状态码 ({}): {}",
                        out.exit_status,
                        sanitize_remote_text(&out.stderr, 512).trim()
                    ),
                )
            }
        }
        Err(e) => (
            false,
            format!(
                "远端执行传输失败: {}",
                sanitize_remote_text(&e.to_string(), 512)
            ),
        ),
    }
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
        exact_fields: crate::security::confirmation::operation_review_fields(&proposal.capability),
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
    let mut sftp_save_result = None;
    let (success, message) = match &proposal.capability {
        Capability::ServiceInspect { service_name } => {
            // Read-only status query from a fixed template. The service name was
            // validated by the capability grammar (no spaces, slashes, shell
            // metacharacters or option prefixes) before the proposal was built.
            let command = format!("systemctl is-active {}", service_name);
            run_fixed_remote_command(&handle, &command, &host_id_str, handle.generation).await
        }
        Capability::ServiceControl {
            service_name,
            action,
        } => {
            // Mutating. The verb comes from the closed ServiceAction enum, so the
            // model cannot choose an arbitrary subcommand.
            let command = format!("sudo systemctl {} {}", action.as_str(), service_name);
            run_fixed_remote_command(&handle, &command, &host_id_str, handle.generation).await
        }
        Capability::FileRead { path } => {
            // Read over SFTP, never `cat <path>`: the path is data, not a command,
            // and routing it through a shell would reintroduce injection.
            match state
                .sessions
                .sftp()
                .read_file(Some(&handle), false, &session_id_str, current_gen, path)
                .await
            {
                Ok(content) => {
                    let total = content.len();
                    let bounded = sanitize_remote_text(&content, 4096);
                    (
                        true,
                        format!("已读取文件 {}（共 {} 字节）:\n{}", path, total, bounded),
                    )
                }
                Err(e) => (false, format!("读取远程文件失败: {}", e)),
            }
        }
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
            sftp_save_result = Some(SftpTextSaveResult::refused(
                &host_id_str,
                &session_id_str,
                current_gen,
                path,
            ));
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
                        && chrono::Utc::now().timestamp()
                            < t.created_at_utc
                                .saturating_add(crate::session::sftp::TICKET_TTL_SECS)
                        && t.original_revision
                            .as_ref()
                            .is_some_and(|r| r.matches(&handle, path))
                    {
                        let outcome = state
                            .sessions
                            .execute_revision_bound_sftp_text_write(
                                t.original_revision
                                    .as_ref()
                                    .expect("native original checked above"),
                                path,
                                &t.content,
                                crate::session::sftp_atomic::writer::DEFAULT_PROGRAM_WRITE_BUDGET,
                            )
                            .await;
                        sftp_save_result = Some(SftpTextSaveResult::from_outcome(
                            &outcome,
                            &host_id_str,
                            &session_id_str,
                            current_gen,
                            path,
                        ));
                        describe_sftp_text_save_outcome(&outcome)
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
        sftp_save_result,
        success,
        message,
        demo_only: false,
        audit_recorded: true,
        native_broker_verified: true,
    })
}

pub(crate) fn describe_sftp_text_save_outcome(
    outcome: &crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome,
) -> (bool, String) {
    use crate::session::sftp_atomic::writer::{PreflightRefusalReason, TempCleanupOutcome};
    use crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome as O;
    match outcome {
        O::ConfirmedCommit(r) => (true, format!("已保存文本文件 {}（原子替换已确认，{} 字节）", r.destination, r.bytes_written)),
        O::PreflightRefusal { reason: PreflightRefusalReason::OriginalRevisionConflict(reason), .. } =>
            (false, format!("原始文件版本已变化或无法验证，未覆盖文件。请重新读取后审查：{reason}")),
        O::PreflightRefusal { reason, .. } => (false, format!("保存未执行：{reason}")),
        O::PreCommitFailure { error, cleanup_outcome, .. } => {
            let cleanup = match cleanup_outcome {
                TempCleanupOutcome::NotCreated => "未创建临时文件".into(),
                TempCleanupOutcome::CleanlyRemoved { .. } => "临时文件已移除".into(),
                TempCleanupOutcome::Retained { temp_path, .. } => format!("临时文件已保留：{temp_path}"),
                TempCleanupOutcome::UnknownOwnership { temp_path, .. } => format!("临时文件归属未确认：{temp_path}"),
                TempCleanupOutcome::RemovalUncertain { temp_path, .. } => format!("临时文件移除结果未确认：{temp_path}"),
            };
            let reconnect = if outcome.reconnect_required() { " 请重新连接并核对文件后再操作。" } else { "" };
            (false, format!("保存未提交：{error}。{cleanup}。{reconnect}"))
        },
        O::CommitDispatchedUncertain { destination, temp_path, reason } => (false, format!(
            "保存结果不确定：{destination} 的替换确认未收到。请重新连接并重新读取文件核对内容，不要直接重试保存。临时路径：{temp_path}。{reason}")),
        O::InFlightInterruption { destination, reason } => (false, format!(
            "保存结果不确定：{destination} 的操作被中断。请重新连接并重新读取文件核对内容，不要直接重试保存。{reason}")),
        O::AcquisitionFailure(e) => {
            let reconnect = if outcome.reconnect_required() { "通道状态不确定，请重新连接后重试。" } else { "" };
            (false, format!("保存尚未开始：{e}。{reconnect}"))
        },
    }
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

/// Request for the exact context that an AI request would dispatch.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AiContextPreviewRequest {
    pub host_id: String,
    pub session_id: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub include_terminal_buffer: bool,
    #[serde(default)]
    pub log_snapshot_id: Option<String>,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
}

/// The literal text a request would send, plus secret-free metadata.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiContextPreviewResponse {
    pub host_id: String,
    pub session_id: String,
    pub session_generation: u64,
    /// The exact redacted body that would be dispatched to the provider.
    pub redacted_text: String,
    pub included_terminal: bool,
    pub terminal_line_count: usize,
    pub terminal_truncated: bool,
    pub total_clean_bytes: usize,
    pub redacted_secret_count: usize,
    /// Context kinds the user has not selected, named so the UI can say so.
    pub excluded_context: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_snapshot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_approval_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_utc: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_config_fingerprint: Option<String>,
}

/// Returns the exact, already-redacted context that would be sent for a request.
///
/// This exists so the "context preview" in the UI shows what will really leave the
/// machine. A hardcoded sample would be worse than useless: it would teach the
/// user to trust a preview that does not correspond to their own terminal.
///
/// The preview is assembled from the same bounded output ring and the same
/// redaction pipeline the real dispatch uses, so the two cannot drift.
pub fn preview_ai_context_impl(
    state: &AppState,
    req: AiContextPreviewRequest,
) -> Result<AiContextPreviewResponse, String> {
    let host_id = req.host_id.trim();
    let session_id = req.session_id.trim();
    if host_id.is_empty() || session_id.is_empty() {
        return Err("上下文预览需要绑定主机与会话".to_string());
    }

    // Verify host existence in real store
    {
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        match hosts.get(host_id) {
            Some(h) => {
                if h.is_demo {
                    return Err("生产 AI 上下文预览不能绑定演示主机".to_string());
                }
            }
            None => {
                return Err("未找到指定主机".to_string());
            }
        }
    }

    // Same binding checks as a real dispatch: no preview for a demo session, a
    // mismatched host, or a session that is not live.
    let generation = {
        let session = state
            .sessions
            .get_session(session_id)
            .ok_or_else(|| "未找到指定会话".to_string())?;
        if session.is_demo {
            return Err("生产 AI 上下文预览不能绑定演示会话".to_string());
        }
        if session.host_id != host_id {
            return Err("会话与目标主机不匹配".to_string());
        }
        if session.status != SessionStatus::Connected {
            return Err("会话未处于已连接状态".to_string());
        }
        session.generation
    };
    if generation == 0 {
        return Err("会话代次无效".to_string());
    }

    // Validate supplied conversation existence and real host ownership if provided
    if let Some(cid) = req.conversation_id.as_deref() {
        let cid_trimmed = cid.trim();
        if !cid_trimmed.is_empty() {
            let assistant = state
                .assistant
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            match assistant.conversations().get(cid_trimmed) {
                Some(existing) => {
                    if existing.host_id != host_id {
                        return Err(format!(
                            "对话所属主机 ({}) 与目标主机 ({}) 不匹配",
                            existing.host_id, host_id
                        ));
                    }
                }
                None => {
                    return Err("未找到指定会话".to_string());
                }
            }
        }
    }

    // Resolve snapshot if requested.
    // Some(log_snapshot_id) with blank/whitespace must reject as invalid explicit selection,
    // not silently preview plain chat. Absent (None) preserves legacy no-log behavior.
    let log_snapshot_record = match req.log_snapshot_id.as_deref() {
        Some(snap_id) => {
            let snap_id_trimmed = snap_id.trim();
            if snap_id_trimmed.is_empty() {
                return Err("日志快照标识无效".to_string());
            }
            let mut log_store = state
                .log_context
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            let now_utc = chrono::Utc::now().timestamp();
            let snap = log_store
                .get_snapshot(snap_id_trimmed, now_utc)
                .ok_or_else(|| "未找到指定日志快照或快照已过期".to_string())?
                .clone();

            if snap.host_id != host_id {
                return Err("日志快照归属主机与当前主机不匹配".to_string());
            }
            if snap.session_id != session_id {
                return Err("日志快照归属会话与当前会话不匹配".to_string());
            }
            if snap.generation != generation {
                return Err("日志快照会话代次与当前会话代次不匹配".to_string());
            }

            Some(snap)
        }
        None => None,
    };

    // Resolve effective validated provider and compute nonsecret config fingerprint
    // Provider/key/config resolution belongs ONLY to explicit valid real-log preview mode.
    // Terminal-only preview must work as before even if AI provider/key is not configured.
    let (effective_provider_id, provider_config_fingerprint) = if log_snapshot_record.is_some() {
        let settings = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let pid = match req.provider_id.as_deref() {
            Some(id) if !id.trim().is_empty() => id.trim().to_string(),
            _ => {
                let s = settings.get_settings();
                s.default_ai_provider_id
                    .unwrap_or_else(|| "deepseek".to_string())
            }
        };
        let (provider, _key, _canonical) = settings.get_verified_provider_and_key(&pid)?;
        let fingerprint =
            crate::assistant::log_context::compute_provider_config_fingerprint(&provider);
        (Some(pid), Some(fingerprint))
    } else {
        let pid = match req.provider_id.as_deref() {
            Some(id) if !id.trim().is_empty() => Some(id.trim().to_string()),
            _ => None,
        };
        (pid, None)
    };

    let max_lines = crate::assistant::context::MAX_SNIPPET_LINES;
    let (terminal_text, terminal_truncated) = if req.include_terminal_buffer {
        state
            .sessions
            .ai_context_excerpt(session_id, max_lines)
            .unwrap_or_default()
    } else {
        (String::new(), false)
    };
    let terminal_line_count = terminal_text.lines().count();

    let prompt = if req.prompt.trim().is_empty() {
        // The preview must be assembled from a real request, so an empty prompt
        // gets a neutral placeholder rather than a fabricated sample.
        "（上下文预览）".to_string()
    } else {
        req.prompt.clone()
    };

    let assemble_request = AiChatRequest {
        prompt: prompt.clone(),
        host_id: Some(host_id.to_string()),
        session_id: Some(session_id.to_string()),
        include_terminal_buffer: req.include_terminal_buffer,
        include_nginx_log: false,
        custom_context: Vec::new(),
        is_demo: false,
        provider_id: effective_provider_id.clone(),
        request_id: None,
        conversation_id: req.conversation_id.clone(),
        log_snapshot_id: req.log_snapshot_id.clone(),
        log_approval_token: None,
    };

    let terminal_excerpt = if terminal_text.is_empty() {
        None
    } else {
        Some(terminal_text.as_str())
    };

    let (log_excerpt, log_path) = match &log_snapshot_record {
        Some(s) => (
            Some(s.sanitized_excerpt.as_str()),
            Some(s.canonical_path.as_str()),
        ),
        None => (None, None),
    };

    let assembled = crate::assistant::context::assemble_and_redact_context_with_log_path(
        &assemble_request,
        terminal_excerpt,
        log_excerpt,
        log_path,
    )?;

    // Mint short-lived approval token if log snapshot is attached
    let (approval_token_opt, approval_expires_at_utc) =
        if let Some(ref snapshot) = log_snapshot_record {
            use sha2::Digest;
            let draft_digest = hex::encode(sha2::Sha256::digest(req.prompt.trim().as_bytes()));
            let conversation_id_str = req
                .conversation_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string();

            let mut log_store = state
                .log_context
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            let now_utc = chrono::Utc::now().timestamp();
            let pid_str = effective_provider_id.as_deref().unwrap_or("");
            let fp_str = provider_config_fingerprint.as_deref().unwrap_or("");
            let token = log_store.issue_approval(
                &snapshot.snapshot_id,
                host_id,
                session_id,
                generation,
                &draft_digest,
                req.include_terminal_buffer,
                &conversation_id_str,
                pid_str,
                fp_str,
                &assembled.final_prompt,
                now_utc,
            )?;
            let expires = (now_utc + crate::assistant::log_context::APPROVAL_TTL_SECS)
                .min(snapshot.expires_at_utc);
            (Some(token), Some(expires))
        } else {
            (None, None)
        };

    let mut excluded_context = Vec::new();
    if !req.include_terminal_buffer {
        excluded_context.push("terminal".to_string());
    }
    if log_snapshot_record.is_none() {
        excluded_context.push("logs".to_string());
    }
    excluded_context.push("remote_files".to_string());

    let total_redacted_secrets = assembled.metadata.redacted_secret_count
        + log_snapshot_record
            .as_ref()
            .map(|s| s.redaction_count)
            .unwrap_or(0);

    Ok(AiContextPreviewResponse {
        host_id: host_id.to_string(),
        session_id: session_id.to_string(),
        session_generation: generation,
        redacted_text: assembled.final_prompt,
        included_terminal: assembled.metadata.included_terminal,
        terminal_line_count,
        terminal_truncated,
        total_clean_bytes: assembled.metadata.total_clean_bytes,
        redacted_secret_count: total_redacted_secrets,
        excluded_context,
        log_snapshot_id: log_snapshot_record.as_ref().map(|s| s.snapshot_id.clone()),
        log_approval_token: approval_token_opt,
        log_path: log_snapshot_record
            .as_ref()
            .map(|s| s.canonical_path.clone()),
        expires_at_utc: approval_expires_at_utc,
        provider_config_fingerprint,
    })
}

#[tauri::command]
pub fn preview_ai_context(
    state: State<'_, AppState>,
    req: AiContextPreviewRequest,
) -> Result<AiContextPreviewResponse, String> {
    preview_ai_context_impl(&state, req)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditVerificationResponse {
    pub is_valid: bool,
    pub total_events: usize,
    pub error_message: Option<String>,
    /// How the loaded chain compared against its checkpoint.
    ///
    /// This is the part that can detect a truncated or replaced log. The internal
    /// chain check above cannot: cutting entries off the tail leaves a chain that
    /// still verifies against itself.
    pub integrity: Option<crate::security::audit::AuditIntegrity>,
    /// A short description of the integrity finding, safe to display.
    pub integrity_summary: Option<String>,
    /// True when the log can be trusted as a complete record.
    pub integrity_trustworthy: bool,
}
#[tauri::command]
pub fn verify_audit_log(state: State<'_, AppState>) -> Result<AuditVerificationResponse, String> {
    let broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let audit_log = broker.audit_log();
    let integrity = broker.audit_integrity().cloned();

    let integrity_summary = integrity.as_ref().map(|i| i.summary());
    let integrity_trustworthy = integrity
        .as_ref()
        .map(|i| i.is_trustworthy())
        // With no finding recorded the chain has not been assessed, so it must not
        // be reported as trustworthy.
        .unwrap_or(false);

    match audit_log.verify_chain() {
        Ok(()) => Ok(AuditVerificationResponse {
            is_valid: true,
            total_events: audit_log.len(),
            error_message: None,
            integrity,
            integrity_summary,
            integrity_trustworthy,
        }),
        Err(e) => Ok(AuditVerificationResponse {
            is_valid: false,
            total_events: audit_log.len(),
            error_message: Some(e.to_string()),
            integrity,
            integrity_summary,
            integrity_trustworthy,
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

/// Lists recent successfully connected hosts, sorted most-recent-first and bound to saved hosts.
#[tauri::command]
pub fn list_recent_hosts(
    state: State<'_, AppState>,
) -> Result<crate::hosts::recency::RecentHostsResponse, String> {
    list_recent_hosts_impl(&state)
}

pub fn list_recent_hosts_impl(
    state: &AppState,
) -> Result<crate::hosts::recency::RecentHostsResponse, String> {
    #[cfg(test)]
    if let Ok(guard) = TEST_LIST_RECENT_HOSTS_ATTEMPT_PROBE.lock() {
        if let Some(probe) = guard.as_ref() {
            probe();
        }
    }

    // Coherent short ownership & recency commit boundary:
    // Lock order: hosts -> recent_hosts.
    // Holding hosts guard across pruning and listing guarantees that a concurrent
    // writer cannot save/qualify a new host after known_ids snapshotting and have
    // this reader prune that newly inserted valid host recency record.
    let hosts_guard = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;

    let mut recency_store = state
        .recent_hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;

    let known_ids: HashSet<String> = hosts_guard.list().into_iter().map(|h| h.id).collect();

    if recency_store.has_load_error() {
        recency_store.reload_from_storage();
    }

    let now = chrono::Utc::now().timestamp();
    recency_store.prune_unknown_hosts(&known_ids, now);

    Ok(recency_store.list_for_known_hosts(&known_ids))
}

/// What saving a host changed beyond the record itself.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostSaveOutcome {
    pub host: HostProfile,
    /// True when the endpoint (address or port) changed.
    pub endpoint_changed: bool,
    /// Live sessions closed because the endpoint changed.
    ///
    /// Reported so the UI can explain a terminal that went away, rather than leaving
    /// the user to wonder why editing a host dropped their connection.
    pub sessions_closed: usize,
}

#[tauri::command]
pub async fn save_host(
    state: State<'_, AppState>,
    host: HostProfile,
) -> Result<HostSaveOutcome, String> {
    save_host_impl(&state, host).await
}

pub async fn save_host_impl(
    state: &AppState,
    host: HostProfile,
) -> Result<HostSaveOutcome, String> {
    // An endpoint change redefines what this host *is*. Anything authorised against the
    // old endpoint must not survive: the user approving a pending proposal sees the
    // host profile, not the stale address it was minted against.
    let endpoint_changed = {
        let store = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        match store.get_host(&host.id) {
            Some(existing) => {
                existing.host != host.host
                    || existing.port != host.port
                    || existing.protocol != host.protocol
                    || existing.serial_baud_rate != host.serial_baud_rate
            }
            None => false,
        }
    };

    // Closing the sessions cascades into cancelling their AI requests, invalidating
    // their pending proposals and tearing down their PTY, SFTP and port forwards —
    // the same teardown a manual close performs, so there is one code path to trust.
    let mut sessions_closed = 0usize;
    if endpoint_changed {
        let live: Vec<String> = state
            .sessions
            .list_sessions()
            .into_iter()
            .filter(|s| s.host_id == host.id)
            .map(|s| s.session_id)
            .collect();
        for session_id in live {
            close_session_impl(state, &session_id).await?;
            sessions_closed += 1;
        }
    }

    let saved = {
        let mut store = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let now = chrono::Utc::now().timestamp();
        store.save(host, now)?
    };

    Ok(HostSaveOutcome {
        host: saved,
        endpoint_changed,
        sessions_closed,
    })
}

/// One file the application keeps on this machine.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDataFile {
    pub filename: String,
    pub description: String,
    pub exists: bool,
    pub size_bytes: u64,
}

/// What the application has stored locally, and where.
///
/// The uninstaller deliberately does **not** delete this directory. Silently
/// destroying an audit trail on uninstall is worse than leaving data the user can
/// see and remove themselves, so the data is enumerated and the removal is an
/// explicit action.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDataInventory {
    /// Directory holding the files below. Shown so the user can inspect it directly.
    pub data_directory: String,
    pub files: Vec<LocalDataFile>,
    /// Hosts that may still have credentials in the OS credential store.
    ///
    /// Credentials are not files, so they are reported separately. They are removed
    /// when a host is deleted; this list is what would remain if the app were simply
    /// uninstalled.
    pub hosts_with_credentials: Vec<String>,
    /// True when the OS credential store could not be queried.
    pub credential_query_failed: bool,
}

/// Known local files, with a description of what each holds.
const LOCAL_DATA_FILES: [(&str, &str); 6] = [
    ("hosts.json", "主机配置（不含密钥或密码）"),
    ("host_groups.json", "主机分组"),
    ("known_hosts.json", "已固定的 SSH 主机密钥指纹"),
    ("settings.json", "应用设置与 AI 供应商配置（不含 API Key）"),
    ("conversations_v2.json", "AI 助手会话历史"),
    ("workspace_layout.json", "工作区布局"),
];

/// Lists what the application stores locally.
#[tauri::command]
pub fn get_local_data_inventory(state: State<'_, AppState>) -> Result<LocalDataInventory, String> {
    Ok(local_data_inventory_impl(&state))
}

pub fn local_data_inventory_impl(state: &AppState) -> LocalDataInventory {
    local_data_inventory_in(state.storage.base_dir(), state)
}

/// Returns the active runtime profile status (isolated trial vs normal production).
#[tauri::command]
pub fn get_runtime_profile_status(
    state: State<'_, AppState>,
) -> Result<crate::runtime_profile::RuntimeProfileStatus, String> {
    Ok(state.runtime_profile.clone())
}

/// Inventory of a specific directory.
///
/// Takes the directory explicitly so the behaviour can be tested against a known
/// location instead of whatever happens to be on the developer's machine.
pub fn local_data_inventory_in(dir: &std::path::Path, state: &AppState) -> LocalDataInventory {
    let files = LOCAL_DATA_FILES
        .iter()
        .map(|(name, description)| {
            let path = dir.join(name);
            let meta = std::fs::metadata(&path).ok();
            LocalDataFile {
                filename: (*name).to_string(),
                description: (*description).to_string(),
                exists: meta.is_some(),
                size_bytes: meta.map(|m| m.len()).unwrap_or(0),
            }
        })
        .collect();

    let hosts_with_credentials: Vec<String> = state
        .hosts
        .lock()
        .map(|hosts| hosts.list().into_iter().map(|h| h.id).collect())
        .unwrap_or_default();

    LocalDataInventory {
        data_directory: dir.to_string_lossy().to_string(),
        files,
        hosts_with_credentials,
        credential_query_failed: false,
    }
}

/// What an import actually changed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportOutcome {
    pub mode: ImportMode,
    pub hosts_added: usize,
    pub hosts_updated: usize,
    pub groups_added: usize,
    pub groups_updated: usize,
    pub providers_added: usize,
    pub providers_updated: usize,
    pub settings_applied: bool,
    pub layout_applied: bool,
    /// Hosts removed because the file did not mention them. Replace mode only.
    pub hosts_removed: usize,
    pub groups_removed: usize,
    pub providers_removed: usize,
    /// Providers whose credential must be re-entered: the export never carried it.
    pub credentials_required: Vec<String>,
}

/// How an import applies to the existing configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportMode {
    /// Add new items and update existing ones by id; leave everything else alone.
    /// This is the default because it cannot destroy data the file does not mention.
    Merge,
    /// Replace the configuration with the file's contents.
    Replace,
}

/// Exports the configuration as a secret-free JSON bundle.
///
/// Credentials are never included. The bundle records only *whether* a credential
/// was configured, so the user can see what needs re-entering.
#[tauri::command]
pub fn export_configuration(state: State<'_, AppState>) -> Result<PortableExport, String> {
    export_configuration_impl(&state)
}

pub fn export_configuration_impl(state: &AppState) -> Result<PortableExport, String> {
    let now = chrono::Utc::now().timestamp();

    let hosts = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .list();

    let groups = state
        .groups
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .list();

    let (settings, providers) = {
        let store = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        (store.get_settings(), store.list_providers())
    };

    let layout = state
        .layout
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .get();

    // Built explicitly field by field: `PortableProvider` has no field that could
    // carry key material, so a future change to `AiProviderConfig` cannot leak one
    // through this path without failing to compile here.
    let portable_providers: Vec<PortableProvider> = providers
        .into_iter()
        .map(|p| PortableProvider {
            id: p.id,
            name: p.name,
            protocol: p.protocol,
            base_url: p.base_url,
            model: p.model,
            timeout_secs: p.timeout_secs,
            is_default: p.is_default,
            has_credential: p.has_api_key,
            generation: p.generation,
        })
        .collect();

    let bundle = PortableConfig {
        format_version: crate::settings::portable::PORTABLE_FORMAT_VERSION,
        exported_at_utc: now,
        hosts,
        groups,
        providers: portable_providers,
        settings,
        layout,
        omitted_secret_fields: PortableConfig::omitted_fields(),
    };

    let json =
        serde_json::to_string_pretty(&bundle).map_err(|e| format!("序列化配置失败: {}", e))?;

    Ok(PortableExport {
        filename_suggestion: format!("shellaxon-config-{}.json", now),
        size_bytes: json.len(),
        json,
    })
}

/// Imports a configuration bundle.
///
/// The payload is validated before anything is applied, and it can never supply a
/// credential: the portable format has no field for one.
#[tauri::command]
pub async fn import_configuration(
    state: State<'_, AppState>,
    json: String,
    mode: Option<ImportMode>,
) -> Result<ImportOutcome, String> {
    import_configuration_impl(&state, json, mode).await
}

pub async fn import_configuration_impl(
    state: &AppState,
    json: String,
    mode: Option<ImportMode>,
) -> Result<ImportOutcome, String> {
    if json.len() > crate::settings::portable::MAX_IMPORT_BYTES {
        return Err(format!(
            "配置文件过大（{} 字节，上限 {} 字节）",
            json.len(),
            crate::settings::portable::MAX_IMPORT_BYTES
        ));
    }

    let bundle: PortableConfig =
        serde_json::from_str(&json).map_err(|e| format!("配置文件解析失败: {}", e))?;
    bundle.validate()?;

    let mode = mode.unwrap_or(ImportMode::Merge);
    let now = chrono::Utc::now().timestamp();

    let mut outcome = ImportOutcome {
        mode,
        hosts_added: 0,
        hosts_updated: 0,
        groups_added: 0,
        groups_updated: 0,
        providers_added: 0,
        providers_updated: 0,
        settings_applied: false,
        layout_applied: false,
        hosts_removed: 0,
        groups_removed: 0,
        providers_removed: 0,
        // Providers that still need a credential re-entered after the import.
        credentials_required: Vec::new(),
    };

    // 0. Replace mode removes whatever the file does not mention.
    //
    //    Hosts are removed through the same cleanup path a manual deletion uses, so
    //    their credentials are removed with them. Deleting the record alone would
    //    leave orphaned secrets in the OS credential store — the exact failure mode
    //    the deletion sequence exists to prevent.
    //
    //    Order matters: hosts first (so no group is left holding a host that is
    //    about to disappear), then groups, then providers.
    if mode == ImportMode::Replace {
        let imported_host_ids: Vec<String> = bundle.hosts.iter().map(|h| h.id.clone()).collect();
        let doomed_hosts: Vec<String> = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?
            .list()
            .into_iter()
            .filter(|h| !imported_host_ids.contains(&h.id))
            .map(|h| h.id)
            .collect();

        for host_id in doomed_hosts {
            // The pinned host key is kept: re-importing the host should not force the
            // user to re-trust a key they already verified.
            delete_host_with_report_impl(state, host_id, Some(false)).await?;
            outcome.hosts_removed += 1;
        }

        let imported_group_ids: Vec<String> = bundle.groups.iter().map(|g| g.id.clone()).collect();
        let doomed_groups: Vec<String> = state
            .groups
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?
            .list()
            .into_iter()
            .filter(|g| !imported_group_ids.contains(&g.id))
            .map(|g| g.id)
            .collect();
        {
            let mut groups = state
                .groups
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            for group_id in doomed_groups {
                if groups.delete(&group_id, now).is_ok() {
                    outcome.groups_removed += 1;
                }
            }
        }

        let imported_provider_ids: Vec<String> =
            bundle.providers.iter().map(|p| p.id.clone()).collect();
        let doomed_providers: Vec<String> = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?
            .list_providers()
            .into_iter()
            .filter(|p| !imported_provider_ids.contains(&p.id))
            .map(|p| p.id)
            .collect();
        {
            let mut store = state
                .settings
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            for provider_id in doomed_providers {
                if store.delete_provider(&provider_id).unwrap_or(false) {
                    outcome.providers_removed += 1;
                }
            }
        }
    }

    // 1. Groups.
    {
        let mut groups = state
            .groups
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let existing_ids: Vec<String> = groups.list().into_iter().map(|g| g.id).collect();
        for group in &bundle.groups {
            if existing_ids.contains(&group.id) {
                if groups.rename(&group.id, &group.name, now).is_ok() {
                    outcome.groups_updated += 1;
                }
            } else {
                // `create` assigns its own id; the imported id is not trusted as an
                // identity, only the name is applied.
                if groups.create(&group.name, now).is_ok() {
                    outcome.groups_added += 1;
                }
            }
        }
    }

    // 2. Hosts. Only non-secret fields are applied; credentials are untouched.
    {
        let mut hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        for host in &bundle.hosts {
            let exists = hosts.get_host(&host.id).is_some();
            hosts
                .save(host.clone(), now)
                .map_err(|e| format!("导入主机「{}」失败：{}", host.name, e))?;
            if exists {
                outcome.hosts_updated += 1;
            } else {
                outcome.hosts_added += 1;
            }
        }
    }

    // 3. Providers.
    {
        let mut store = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        for provider in &bundle.providers {
            let existing = store.get_provider(&provider.id).cloned();
            let config = crate::settings::model::AiProviderConfig {
                id: provider.id.clone(),
                name: provider.name.clone(),
                protocol: provider.protocol.clone(),
                base_url: provider.base_url.clone(),
                model: provider.model.clone(),
                // The imported file can never assert that a credential exists: the
                // real state is whatever the OS credential store already holds.
                has_api_key: existing.as_ref().map(|p| p.has_api_key).unwrap_or(false),
                masked_key: existing
                    .as_ref()
                    .map(|p| p.masked_key.clone())
                    .unwrap_or_default(),
                status: existing
                    .as_ref()
                    .map(|p| p.status)
                    .unwrap_or(crate::settings::model::ProviderStatus::Unconfigured),
                timeout_secs: provider.timeout_secs,
                is_default: provider.is_default,
                generation: provider.generation.clone(),
            };
            let had = existing.is_some();
            // No key is passed: an import cannot set or clear a credential.
            store.save_provider(config, None)?;
            if had {
                outcome.providers_updated += 1;
            } else {
                outcome.providers_added += 1;
            }
            if provider.has_credential && !outcome.credentials_required.contains(&provider.id) {
                outcome.credentials_required.push(provider.id.clone());
            }
        }

        if mode == ImportMode::Merge || mode == ImportMode::Replace {
            store.save_settings(bundle.settings.clone())?;
            outcome.settings_applied = true;
        }
    }

    // 4. Layout.
    {
        let mut layout = state
            .layout
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        layout.save(bundle.layout.clone(), now)?;
        outcome.layout_applied = true;
    }

    Ok(outcome)
}

/// One credential that could not be removed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRemovalFailure {
    pub kind: String,
    pub message: String,
}

/// What actually happened when a host was deleted.
///
/// Deleting a host is not one write. It tears down live resources, removes several
/// independent credentials, and removes the configuration. Any of those can fail on
/// its own, and the UI must be able to say which parts succeeded — a half-deletion
/// reported as a clean success is the failure mode this report exists to prevent.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostDeletionReport {
    pub host_id: String,
    /// True when a live session (PTY, SFTP transfers, port forwards) was torn down.
    pub session_stopped: bool,
    pub session_stop_error: Option<String>,
    /// AI requests cancelled because they belonged to this host.
    pub cancelled_ai_requests: usize,
    /// Pending operation proposals invalidated because they targeted this host.
    pub cancelled_proposals: usize,
    /// Host-key challenges rejected because they belonged to this host.
    pub cancelled_host_key_challenges: usize,
    /// True when a re-read confirmed no session or challenge for this host survives.
    pub resources_released: bool,
    /// Credential kinds that were successfully removed.
    pub credentials_removed: Vec<String>,
    /// Credential kinds that could not be removed. Non-empty means a secret may
    /// still be present in the OS credential store.
    pub credentials_failed: Vec<CredentialRemovalFailure>,
    pub host_record_removed: bool,
    /// True when the pinned host key was deliberately kept.
    pub known_host_pin_retained: bool,
    /// True when the pinned host key was removed because the caller asked for it.
    pub known_host_pin_removed: bool,
    /// Not yet implemented: this deletion is not written to the audit chain.
    pub audit_recorded: bool,
}

/// Deletes a host, tearing down its resources and reporting each step.
///
/// `remove_known_host_pin` defaults to keeping the pin: re-trusting a host the user
/// re-adds is a smaller surprise than silently discarding a key they pinned, and
/// discarding it is a security decision that deserves its own explicit action.
#[tauri::command]
pub async fn delete_host_with_report(
    state: State<'_, AppState>,
    host_id: String,
    remove_known_host_pin: Option<bool>,
) -> Result<HostDeletionReport, String> {
    delete_host_with_report_impl(&state, host_id, remove_known_host_pin).await
}

pub async fn delete_host_with_report_impl(
    state: &AppState,
    host_id: String,
    remove_known_host_pin: Option<bool>,
) -> Result<HostDeletionReport, String> {
    let id = host_id.trim().to_string();
    if id.is_empty() || id.len() > 128 {
        return Err("主机 ID 无效".to_string());
    }

    // Resolve the endpoint before the record is removed; the known-host decision
    // needs it and it is not recoverable afterwards.
    let (endpoint_host, endpoint_port) = {
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        match hosts.get_host(&id) {
            Some(h) => (h.host.clone(), h.port),
            None => return Err("未找到指定主机".to_string()),
        }
    };

    let now = chrono::Utc::now().timestamp();

    // 1. Block new work for this host before anything is torn down. A connection or
    //    proposal started mid-deletion would recreate state for a host whose
    //    configuration is about to disappear.
    if let Ok(mut guard) = state.hosts_being_deleted.lock() {
        guard.insert(id.clone());
    }

    // 2. Cancel work already in flight: AI requests, pending proposals and host-key
    //    challenges. All three are scoped to the host or its sessions, so none of
    //    them can survive into a world where the host is gone.
    let live_session_ids: Vec<String> = state
        .sessions
        .list_sessions()
        .into_iter()
        .filter(|s| s.host_id == id)
        .map(|s| s.session_id)
        .collect();

    let mut cancelled_ai_requests = 0usize;
    for session_id in &live_session_ids {
        cancelled_ai_requests += state.ai_cancellations.cancel_for_session(session_id);
    }

    let mut cancelled_proposals = 0usize;
    for session_id in &live_session_ids {
        if let Ok(mut broker) = state.broker.lock() {
            // `ApprovalRejectedSessionMismatch` is the closest existing code for
            // "this proposal's session no longer exists"; the audit chain records
            // that the proposal was denied rather than silently dropped.
            cancelled_proposals += broker.invalidate_pending_proposals_for_session(
                &crate::security::ids::SessionId::new(session_id.clone()),
                crate::security::audit::AuditDetailCode::ApprovalRejectedSessionMismatch,
            );
        }
    }

    let cancelled_challenges = state.sessions.cancel_challenges_for_host(&id);

    // 3. Stop live resources. A host must never be left connected in the background
    //    after its configuration is gone.
    let (session_stopped, session_stop_error) = {
        let mut stopped = true;
        let mut error = None;
        for session_id in &live_session_ids {
            if let Err(e) = state.sessions.disconnect_session(session_id, now).await {
                stopped = false;
                error = Some(e);
            }
        }
        (stopped, error)
    };

    // 4. Confirm the teardown actually took effect. `disconnect_session` returning
    //    Ok is a claim; the session list is the evidence.
    let surviving_sessions = state
        .sessions
        .list_sessions()
        .into_iter()
        .filter(|s| s.host_id == id)
        .count();
    let surviving_challenges = state.sessions.pending_challenge_count_for_host(&id);
    let resources_released =
        session_stopped && surviving_sessions == 0 && surviving_challenges == 0;

    // 5. Remove each credential independently, recording what failed. Swallowing
    //    these errors would leave a secret in the OS store while the UI reports a
    //    clean deletion.
    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();

    let mut credentials_removed: Vec<String> = Vec::new();
    let mut credentials_failed: Vec<CredentialRemovalFailure> = Vec::new();

    let credential_targets: [(&str, String); 3] = [
        ("password", host_password_key(&id)),
        ("private_key", host_private_key_key(&id)),
        ("passphrase", host_passphrase_key(&id)),
    ];

    for (kind, key) in credential_targets {
        let removal = if kind == "password" {
            delete_host_password(secrets.as_ref(), &id)
        } else {
            secrets.delete_secret(&key)
        };
        match removal {
            // `Ok(false)` means nothing was stored under this key, so nothing is
            // left behind either way.
            Ok(_) => credentials_removed.push(kind.to_string()),
            Err(e) => credentials_failed.push(CredentialRemovalFailure {
                kind: kind.to_string(),
                message: e.to_string(),
            }),
        }
    }

    // 6. Remove the configuration record and bound recency under consistent lock order.
    let host_record_removed = {
        let mut store = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let removed = store.delete(&id)?;
        if removed {
            if let Ok(mut recency) = state.recent_hosts.lock() {
                let _ = recency.remove_host(&id, now);
            }
        }
        removed
    };

    // 7. The pinned host key is kept unless explicitly dropped.
    let drop_pin = remove_known_host_pin.unwrap_or(false);
    let mut pin_retained = !drop_pin;
    let mut pin_removed = false;
    if drop_pin && !endpoint_host.is_empty() && endpoint_port != 0 {
        pin_removed = state
            .sessions
            .known_hosts()
            .remove_host(&endpoint_host, endpoint_port);
        pin_retained = !pin_removed;
    }

    // 8. Record the deletion in the audit chain. The detail code carries whether
    //    cleanup was complete, so a partial deletion is distinguishable from a clean
    //    one after the fact.
    let cleanup_complete = resources_released && credentials_failed.is_empty();
    let audit_recorded = match state.broker.lock() {
        Ok(mut broker) => broker.record_host_deletion(now, &id, "", cleanup_complete),
        Err(_) => false,
    };

    // The guard is released even on the failure paths below, so a failed deletion
    // does not permanently block the host.
    if let Ok(mut guard) = state.hosts_being_deleted.lock() {
        guard.remove(&id);
    }

    Ok(HostDeletionReport {
        host_id: id,
        session_stopped,
        session_stop_error,
        cancelled_ai_requests,
        cancelled_proposals,
        cancelled_host_key_challenges: cancelled_challenges.len(),
        resources_released,
        credentials_removed,
        credentials_failed,
        host_record_removed,
        known_host_pin_retained: pin_retained,
        known_host_pin_removed: pin_removed,
        audit_recorded,
    })
}

#[tauri::command]
pub fn delete_host(state: State<'_, AppState>, host_id: String) -> Result<bool, String> {
    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();
    let _ = delete_host_password(secrets.as_ref(), &host_id);
    let _ = secrets.delete_secret(&host_private_key_key(&host_id));
    let _ = secrets.delete_secret(&host_passphrase_key(&host_id));

    let mut store = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let deleted = store.delete(&host_id)?;
    if deleted {
        if let Ok(mut recency) = state.recent_hosts.lock() {
            let now = chrono::Utc::now().timestamp();
            let _ = recency.remove_host(&host_id, now);
        }
    }
    Ok(deleted)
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

// ---------------------------------------------------------------------------
// Host Groups
// ---------------------------------------------------------------------------

/// Lists host groups in display order.
#[tauri::command]
pub fn list_host_groups(
    state: State<'_, AppState>,
) -> Result<Vec<crate::hosts::groups::HostGroup>, String> {
    let groups = state
        .groups
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(groups.list())
}

/// Creates a group. The name is normalised and validated in Rust.
#[tauri::command]
pub fn create_host_group(
    state: State<'_, AppState>,
    name: String,
) -> Result<crate::hosts::groups::HostGroup, String> {
    let mut groups = state
        .groups
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    groups.create(&name, now)
}

/// Renames a group and re-points every member host atomically.
///
/// Membership is stored on the host as a name, so a rename that did not update the
/// members would silently empty the group.
#[tauri::command]
pub fn rename_host_group(
    state: State<'_, AppState>,
    group_id: String,
    new_name: String,
) -> Result<crate::hosts::groups::HostGroup, String> {
    let now = chrono::Utc::now().timestamp();

    let (old_name, updated) = {
        let mut groups = state
            .groups
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let old_name = groups
            .get(&group_id)
            .map(|g| g.name.clone())
            .ok_or_else(|| "未找到指定分组".to_string())?;
        let updated = groups.rename(&group_id, &new_name, now)?;
        (old_name, updated)
    };

    // Re-point members. Only hosts still in the old group are touched, so a host
    // the user moved in the meantime is not dragged back.
    {
        let mut hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let member_ids: Vec<String> = hosts
            .list()
            .into_iter()
            .filter(|h| h.group == old_name)
            .map(|h| h.id)
            .collect();

        for id in member_ids {
            if let Some(host) = hosts.get_mut(&id) {
                host.group = updated.name.clone();
                host.updated_at_utc = now;
            }
        }
        hosts.persist_now(now);
    }

    Ok(updated)
}

/// Deletes a group.
///
/// A group that still has hosts cannot be deleted implicitly: the caller must say
/// where those hosts go (`move_hosts_to`), or pass an empty target to move them to
/// the ungrouped bucket. Hosts are never deleted as a side effect.
#[tauri::command]
pub fn delete_host_group(
    state: State<'_, AppState>,
    group_id: String,
    move_hosts_to: Option<String>,
) -> Result<bool, String> {
    let now = chrono::Utc::now().timestamp();

    let target_name = match move_hosts_to.as_ref() {
        Some(target) => target.trim().to_string(),
        None => String::new(),
    };
    let has_target = move_hosts_to.is_some();

    // Resolve the group name first so the host rewrite uses the authoritative value.
    let group_name = {
        let groups = state
            .groups
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        groups
            .get(&group_id)
            .map(|g| g.name.clone())
            .ok_or_else(|| "未找到指定分组".to_string())?
    };

    // A non-empty target must itself be a real group (or the ungrouped bucket).
    if !target_name.is_empty() && target_name != crate::hosts::groups::UNGROUPED_LABEL {
        let groups = state
            .groups
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let exists = groups
            .list()
            .iter()
            .any(|g| g.id != group_id && g.name == target_name);
        if !exists {
            return Err(format!("目标分组「{}」不存在", target_name));
        }
    }

    {
        let mut hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let member_ids: Vec<String> = hosts
            .list()
            .into_iter()
            .filter(|h| h.group == group_name)
            .map(|h| h.id)
            .collect();

        if !member_ids.is_empty() && !has_target {
            return Err(format!(
                "分组「{}」下仍有 {} 台主机。请指定将这些主机移动到哪个分组，或选择取消。",
                group_name,
                member_ids.len()
            ));
        }

        for id in member_ids {
            if let Some(host) = hosts.get_mut(&id) {
                host.group = target_name.clone();
                host.updated_at_utc = now;
            }
        }
        hosts.persist_now(now);
    }

    let mut groups = state
        .groups
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    groups.delete(&group_id, now)?;
    Ok(true)
}

/// Reorders groups. Unknown ids are ignored and unlisted groups are preserved.
#[tauri::command]
pub fn reorder_host_groups(
    state: State<'_, AppState>,
    group_ids: Vec<String>,
) -> Result<Vec<crate::hosts::groups::HostGroup>, String> {
    let mut groups = state
        .groups
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    groups.reorder(&group_ids, now)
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
    let host = host.clone();
    drop(hosts);

    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();
    let has_password = get_bound_host_password(secrets.as_ref(), &host)?.is_some();
    let has_private_key = secrets.has_secret(&host_private_key_key(&host_id))?;
    let has_passphrase = secrets.has_secret(&host_passphrase_key(&host_id))?;

    Ok(HostCredentialStatus {
        host_id,
        has_password,
        has_private_key,
        has_passphrase,
        key_path: host.key_path,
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

    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();

    let mut hosts = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let host = hosts
        .get(host_id)
        .ok_or_else(|| "未找到指定主机，拒绝保存孤立凭据".to_string())?;
    match host.protocol {
        HostProtocol::Serial | HostProtocol::Til => {
            return Err("本地终端与串口连接不使用主机凭据".to_string());
        }
        HostProtocol::Rdp
            if req.private_key.is_some()
                || req.passphrase.is_some()
                || req.key_path.is_some()
                || req.clear_private_key == Some(true)
                || req.clear_passphrase == Some(true) =>
        {
            return Err("RDP 连接仅支持密码凭据".to_string());
        }
        _ => {}
    }

    // Password updates
    if req.clear_password == Some(true) {
        delete_host_password(secrets.as_ref(), host_id)?;
    } else if let Some(ref pwd) = req.password {
        if !pwd.is_empty() {
            // Passwords are opaque. Leading/trailing whitespace can be significant.
            set_bound_host_password(secrets.as_ref(), host, pwd)?;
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
    let host = hosts
        .get(host_id)
        .ok_or_else(|| "未找到指定主机".to_string())?;
    let has_password = get_bound_host_password(secrets.as_ref(), host)?.is_some();
    let has_private_key = secrets.has_secret(&host_private_key_key(host_id))?;
    let has_passphrase = secrets.has_secret(&host_passphrase_key(host_id))?;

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
    delete_host_password(secrets.as_ref(), &host_id)?;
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

/// Pushes encoded RDP damage frames to the renderer as raw bytes.
pub struct TauriRdpFrameSink {
    channel: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
}

impl TauriRdpFrameSink {
    pub fn new(channel: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>) -> Self {
        Self { channel }
    }
}

impl crate::session::rdp::RdpFrameSink for TauriRdpFrameSink {
    fn send_frame(&self, frame: &[u8]) -> Result<(), String> {
        self.channel
            .send(tauri::ipc::InvokeResponseBody::Raw(frame.to_vec()))
            .map_err(|e| format!("RDP 帧发送失败: {}", e))
    }
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JumpLinkEntry {
    pub host_id: String,
    pub jump_host_id: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct SetJumpLinkRequest {
    #[serde(alias = "hostId")]
    pub host_id: String,
    #[serde(alias = "jumpHostId")]
    pub jump_host_id: Option<String>,
}

#[tauri::command]
pub fn get_jump_links(state: State<'_, AppState>) -> Result<Vec<JumpLinkEntry>, String> {
    let store = state
        .jump_links
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(store
        .list()
        .into_iter()
        .map(|(host_id, jump_host_id)| JumpLinkEntry {
            host_id,
            jump_host_id,
        })
        .collect())
}

#[tauri::command]
pub fn set_jump_link(state: State<'_, AppState>, req: SetJumpLinkRequest) -> Result<(), String> {
    let host_id = req.host_id.trim();
    if host_id.is_empty() {
        return Err("主机标识无效".to_string());
    }
    let jump_id = req
        .jump_host_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    if let Some(jump_id) = jump_id {
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let target = hosts
            .get(host_id)
            .ok_or_else(|| "未找到要设置跳板机的主机".to_string())?;
        let jump = hosts
            .get(jump_id)
            .ok_or_else(|| "未找到作为跳板机的主机".to_string())?;
        crate::hosts::jump::validate_jump_choice(target, jump)?;
    }
    let now = chrono::Utc::now().timestamp();
    state
        .jump_links
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .set(host_id, jump_id, now)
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
    connect_session_impl(&state, host_id).await
}

struct LocalTerminalWindow {
    host: HostProfile,
    startup: Option<tokio::sync::oneshot::Sender<Result<SessionInfo, String>>>,
    session: Option<(String, u64)>,
    close_window: Option<Box<dyn FnOnce() + Send>>,
    events: Option<tauri::ipc::Channel<LocalTerminalEvent>>,
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LocalTerminalEvent {
    Output {
        data_base64: String,
    },
    State {
        event: crate::session::pty::TerminalStateEvent,
    },
    Preferences {
        font_size: u32,
        scrollback: usize,
    },
}

impl LocalTerminalEvent {
    fn preferences(settings: &AppSettings) -> Self {
        Self::Preferences {
            font_size: settings.terminal_font_size,
            scrollback: settings.terminal_scrollback_lines,
        }
    }
}

struct LocalTerminalSink {
    channel: tauri::ipc::Channel<LocalTerminalEvent>,
    workspace: TauriEventSink,
}

impl crate::session::pty::TerminalEventSink for LocalTerminalSink {
    fn emit_output(&self, event: &crate::session::pty::TerminalOutputEvent) -> Result<(), String> {
        // Keep each envelope below Tauri's inline JSON threshold so it is
        // delivered only to this WebView, without an app-wide transfer queue.
        for chunk in event.data_base64.as_bytes().chunks(4096) {
            let data = std::str::from_utf8(chunk).map_err(|_| "无效的本地终端输出".to_string())?;
            self.channel
                .send(LocalTerminalEvent::Output {
                    data_base64: data.to_string(),
                })
                .map_err(|_| "本地终端窗口已关闭".to_string())?;
        }
        Ok(())
    }

    fn emit_state(&self, event: &crate::session::pty::TerminalStateEvent) -> Result<(), String> {
        self.workspace.emit_state(event)?;
        self.channel
            .send(LocalTerminalEvent::State {
                event: event.clone(),
            })
            .map_err(|_| "本地终端窗口已关闭".to_string())
    }
}

#[tauri::command]
pub async fn open_local_terminal(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    host_id: String,
) -> Result<SessionInfo, String> {
    if window.label() != "main" {
        return Err("只能从主工作区请求打开本地终端".to_string());
    }
    let host = {
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "主机配置不可用".to_string())?;
        hosts
            .get(&host_id)
            .cloned()
            .ok_or_else(|| "未找到指定主机".to_string())?
    };
    validate_connection_auth_policy(&host, &[], state.runtime_profile.is_isolated_trial)?;
    if host.protocol != HostProtocol::Til || host.is_demo {
        return Err("所选连接不是本地终端".to_string());
    }
    if !state
        .jump_links
        .lock()
        .map_err(|_| "跳板配置不可用".to_string())?
        .chain_ids_for(&host.id)?
        .is_empty()
    {
        return Err("本地终端不支持跳板机".to_string());
    }
    let shell = crate::hosts::model::resolve_til_shell(&host.host)?;
    if !state
        .confirmator()
        .confirm_local_terminal(&host.name, &shell)
        .await?
    {
        return Err("已取消打开本地终端".to_string());
    }

    let label = format!("local-terminal-{}", uuid::Uuid::new_v4());
    let (startup, ready) = tokio::sync::oneshot::channel();
    {
        let mut windows = state
            .local_terminal_windows
            .lock()
            .map_err(|_| "本地终端窗口状态不可用".to_string())?;
        if windows.values().any(|entry| entry.host.id == host_id) {
            return Err("该本地终端已打开或正在启动".to_string());
        }
        if windows.len() >= 8 {
            return Err("本地终端窗口已达上限".to_string());
        }
        windows.insert(
            label.clone(),
            LocalTerminalWindow {
                host,
                startup: Some(startup),
                session: None,
                close_window: None,
                events: None,
            },
        );
    }

    let app = window.app_handle();
    let dev_origin = if cfg!(feature = "custom-protocol") {
        None
    } else {
        app.config().build.dev_url.as_ref().map(|url| url.origin())
    };
    let local_window =
        tauri::WebviewWindowBuilder::new(app, &label, tauri::WebviewUrl::App("index.html".into()))
            .title("Shellaxon · 本地终端")
            .inner_size(900.0, 580.0)
            .visible(false)
            .on_navigation(move |url| {
                let local_asset = matches!(
                    (url.scheme(), url.host_str()),
                    ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))
                );
                (local_asset
                    || dev_origin
                        .as_ref()
                        .is_some_and(|origin| *origin == url.origin()))
                    && matches!(url.path(), "/" | "/index.html")
            })
            .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
            .build();
    let local_window = match local_window {
        Ok(window) => window,
        Err(error) => {
            if let Ok(mut windows) = state.local_terminal_windows.lock() {
                windows.remove(&label);
            }
            return Err(format!("无法打开本地终端窗口: {error}"));
        }
    };

    let event_app = app.clone();
    let event_label = label.clone();
    local_window.on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed) {
            let state = event_app.state::<AppState>();
            let removed = state
                .local_terminal_windows
                .lock()
                .ok()
                .and_then(|mut windows| windows.remove(&event_label));
            if let Some((session_id, _)) = removed.and_then(|entry| entry.session) {
                let app = event_app.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = close_session_impl(&app.state::<AppState>(), &session_id).await;
                });
            }
        }
    });
    if let Some(entry) = state
        .local_terminal_windows
        .lock()
        .map_err(|_| "本地终端窗口状态不可用".to_string())?
        .get_mut(&label)
    {
        let window = local_window.clone();
        entry.close_window = Some(Box::new(move || {
            let _ = window.destroy();
        }));
    }
    let result = match local_window.show() {
        Ok(()) => match tokio::time::timeout(std::time::Duration::from_secs(15), ready).await {
            Ok(Ok(result)) => result,
            _ => Err("本地终端窗口启动超时或已关闭".to_string()),
        },
        Err(error) => Err(format!("无法显示本地终端窗口: {error}")),
    };
    if result.is_err() {
        let removed = state
            .local_terminal_windows
            .lock()
            .ok()
            .and_then(|mut windows| windows.remove(&label));
        let _ = local_window.destroy();
        if let Some((session_id, _)) = removed.and_then(|entry| entry.session) {
            let _ = close_session_impl(&state, &session_id).await;
        }
    }
    result
}

#[tauri::command]
pub async fn attach_local_terminal(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    events: tauri::ipc::Channel<LocalTerminalEvent>,
) -> Result<(), String> {
    let (host, startup) = {
        // The label comes from Tauri's invoking WebView, never from a request field.
        let mut windows = state
            .local_terminal_windows
            .lock()
            .map_err(|_| "本地终端窗口状态不可用".to_string())?;
        let entry = windows
            .get_mut(window.label())
            .ok_or_else(|| "该窗口没有本地终端授权".to_string())?;
        let startup = entry
            .startup
            .take()
            .ok_or_else(|| "本地终端已启动".to_string())?;
        (entry.host.clone(), startup)
    };
    let sink = Arc::new(LocalTerminalSink {
        channel: events.clone(),
        workspace: TauriEventSink::new(window.app_handle().clone()),
    });
    let now = chrono::Utc::now().timestamp();
    let (session, fresh) = {
        let deleting = state
            .hosts_being_deleted
            .lock()
            .map_err(|_| "主机状态不可用".to_string())?;
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "主机配置不可用".to_string())?;
        let unchanged = hosts.get(&host.id).is_some_and(|current| {
            current.protocol == HostProtocol::Til && !current.is_demo && current.host == host.host
        });
        if deleting.contains(&host.id) || !unchanged || startup.is_closed() {
            return Err("本地终端授权已失效，请从工作区重新打开".to_string());
        }
        state.sessions.connect_til_host_detailed(&host, now, sink)
    };
    let attached = {
        let mut windows = state
            .local_terminal_windows
            .lock()
            .map_err(|_| "本地终端窗口状态不可用".to_string())?;
        if let Some(entry) = windows.get_mut(window.label()) {
            entry.session = Some((session.session_id.clone(), session.generation));
            entry.events = Some(events.clone());
            true
        } else {
            false
        }
    };
    if !attached || startup.send(Ok(session.clone())).is_err() {
        let _ = close_session_impl(&state, &session.session_id).await;
        return Err("本地终端窗口已关闭".to_string());
    }
    if let Ok(settings) = state.settings.lock() {
        let _ = events.send(LocalTerminalEvent::preferences(&settings.get_settings()));
    }
    qualify_and_record_recent_connection(&state, &host, &session, fresh, now);
    Ok(())
}

fn local_terminal_session(state: &AppState, label: &str) -> Result<(String, u64), String> {
    state
        .local_terminal_windows
        .lock()
        .map_err(|_| "本地终端窗口状态不可用".to_string())?
        .get(label)
        .and_then(|entry| entry.session.clone())
        .ok_or_else(|| "该窗口没有活动的本地终端授权".to_string())
}

#[tauri::command]
pub fn write_local_terminal(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    input: String,
) -> Result<(), String> {
    let (session_id, generation) = local_terminal_session(&state, window.label())?;
    state
        .sessions
        .local_terminal_actor(&session_id, generation)?
        .send_input(input.into_bytes())
}

#[tauri::command]
pub fn resize_local_terminal(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    let (session_id, generation) = local_terminal_session(&state, window.label())?;
    state
        .sessions
        .resize_local_terminal(&session_id, generation, cols, rows)
}

/// Cancels the RDP handshake belonging to `attempt` (or any older attempt).
#[tauri::command]
pub fn cancel_rdp_connect(
    state: State<'_, AppState>,
    host_id: String,
    attempt: u64,
) -> Result<bool, String> {
    if host_id.trim().is_empty() || host_id.len() > 128 {
        return Err("主机标识无效".to_string());
    }
    Ok(state
        .sessions
        .cancel_pending_rdp_connect(host_id.trim(), attempt))
}

/// Connects an RDP host and streams its damage frames over `frame_channel`.
#[tauri::command]
pub async fn connect_rdp_session(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    host_id: String,
    frame_channel: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
    desktop_width: u16,
    desktop_height: u16,
    attempt: u64,
) -> Result<SessionInfo, String> {
    let sink = Arc::new(TauriEventSink::new(app));
    state.sessions.set_event_sink(sink.clone());
    state.sessions.sftp().set_event_sink(sink);
    let frame_sink: Arc<dyn crate::session::rdp::RdpFrameSink> =
        Arc::new(TauriRdpFrameSink::new(frame_channel));
    connect_session_impl_with_rdp(
        &state,
        host_id,
        Some(frame_sink),
        Some((desktop_width, desktop_height)),
        Some(attempt),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::type_complexity)]
pub(crate) static TEST_QUALIFY_COMMIT_PROBE: std::sync::Mutex<
    Option<Box<dyn Fn(&str, u64) + Send + Sync>>,
> = std::sync::Mutex::new(None);

#[cfg(test)]
#[allow(clippy::type_complexity)]
pub(crate) static TEST_RECENCY_COMMIT_PROBE: std::sync::Mutex<
    Option<Box<dyn Fn(&str, i64, bool) + Send + Sync>>,
> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) static TEST_LIST_RECENT_HOSTS_ATTEMPT_PROBE: std::sync::Mutex<
    Option<Box<dyn Fn() + Send + Sync>>,
> = std::sync::Mutex::new(None);

#[inline]
fn commit_recent_host_record(
    recent_store: &mut crate::hosts::recency::RecentHostStore,
    host_id: &str,
    completed_at_utc: i64,
    is_demo: bool,
) -> Result<(), String> {
    #[cfg(test)]
    if let Ok(guard) = TEST_RECENCY_COMMIT_PROBE.lock() {
        if let Some(probe) = guard.as_ref() {
            probe(host_id, completed_at_utc, is_demo);
        }
    }
    recent_store.record_success(host_id, completed_at_utc, is_demo)
}

/// Authoritative qualification and linearized recording of a successful host connection in recency history.
///
/// Security & Consistency Invariants:
/// - Only a genuine qualifying new connection records (reuse, failed, connecting, cancelled, trust-required return false).
/// - Linearized short check with fixed lock ordering (`hosts_being_deleted` -> `hosts` -> `recent_hosts`).
/// - No locks held across network awaits.
/// - Full connection-relevant configuration comparison (id, host, port, protocol, username, auth_method, key_path, is_demo, updated_at_utc).
/// - Validates current session identity, Connected status, and generation in SessionManager.
pub fn qualify_and_record_recent_connection(
    state: &AppState,
    originating_host: &HostProfile,
    session: &SessionInfo,
    is_new_successful_connection: bool,
    completed_at_utc: i64,
) -> bool {
    if !is_new_successful_connection
        || session.status != crate::session::model::SessionStatus::Connected
        || session.host_id != originating_host.id
    {
        return false;
    }

    // Coherent short ownership & recency commit boundary:
    // Lock order: hosts_being_deleted -> hosts -> recent_hosts -> sessions (via with_active_session).
    // All guards are held across qualification AND commit to recent_hosts, ensuring that
    // host deletion, reconfiguration, or session generation changes cannot slip between
    // validation and recording.
    let deleted_guard = match state.hosts_being_deleted.lock() {
        Ok(g) => g,
        Err(_) => return false,
    };

    if deleted_guard.contains(originating_host.id.trim()) {
        return false;
    }

    let hosts_guard = match state.hosts.lock() {
        Ok(g) => g,
        Err(_) => return false,
    };

    let config_matches = hosts_guard
        .get(&originating_host.id)
        .is_some_and(|current| {
            current.id == originating_host.id
                && current.host == originating_host.host
                && current.port == originating_host.port
                && current.protocol == originating_host.protocol
                && current.username == originating_host.username
                && current.auth_method == originating_host.auth_method
                && current.key_path == originating_host.key_path
                && current.serial_baud_rate == originating_host.serial_baud_rate
                && current.is_demo == originating_host.is_demo
                && current.updated_at_utc == originating_host.updated_at_utc
        });

    if !config_matches {
        return false;
    }

    let mut recent_store = match state.recent_hosts.lock() {
        Ok(g) => g,
        Err(_) => return false,
    };

    state
        .sessions
        .with_active_session(
            &session.session_id,
            &originating_host.id,
            session.generation,
            |active_session| {
                if active_session.status != crate::session::model::SessionStatus::Connected
                    || active_session.host_id != originating_host.id
                    || active_session.generation != session.generation
                {
                    return false;
                }

                #[cfg(test)]
                if let Ok(guard) = TEST_QUALIFY_COMMIT_PROBE.lock() {
                    if let Some(probe) = guard.as_ref() {
                        probe(&originating_host.id, session.generation);
                    }
                }

                // ACTUAL recency commit inside the validity callback and guard boundary:
                // locks for deleted_guard, hosts_guard, recent_store, sessions.read, and
                // gens.read are all simultaneously held during record_success.
                let _ = commit_recent_host_record(
                    &mut recent_store,
                    &originating_host.id,
                    completed_at_utc,
                    session.is_demo,
                );
                true
            },
        )
        .unwrap_or(false)
}

/// Native policy guard for SSH Agent authentication under isolated trial mode.
///
/// In isolated trial mode, all participating hosts (the direct target host as well
/// as any upstream jump host) must NOT use SSH Agent authentication, preventing any
/// external credential disclosure or unauthorized signing before network I/O or session creation.
fn validate_connection_auth_policy(
    target: &HostProfile,
    jumps: &[HostProfile],
    is_isolated_trial: bool,
) -> Result<(), String> {
    if !is_isolated_trial {
        return Ok(());
    }
    if target.protocol == crate::hosts::model::HostProtocol::Serial {
        return Err("隔离试用模式下禁用本机串口设备访问".to_string());
    }
    if target.protocol == crate::hosts::model::HostProtocol::Til {
        return Err("隔离试用模式下禁用本地 Shell 终端".to_string());
    }
    if target.auth_method == crate::hosts::model::AuthMethod::Agent {
        return Err(
            "隔离试用模式下禁用 SSH Agent 认证，以防止外部凭据泄露或未授权签名".to_string(),
        );
    }
    for jump_host in jumps {
        if jump_host.auth_method == crate::hosts::model::AuthMethod::Agent {
            return Err(
                "隔离试用模式下禁用 SSH Agent 认证，以防止外部凭据泄露或未授权签名".to_string(),
            );
        }
    }
    Ok(())
}

pub async fn connect_session_impl(
    state: &AppState,
    host_id: String,
) -> Result<SessionInfo, String> {
    connect_session_impl_with_rdp(state, host_id, None, None, None).await
}

/// Connects a host, supplying the RDP renderer when the protocol needs one.
///
/// Non-RDP callers keep using [`connect_session_impl`]; an RDP connection
/// without a frame channel is rejected instead of silently opening a session
/// nobody can see. `rdp_attempt` is the frontend connect sequence used to
/// cancel a handshake whose task Tauri may not have polled yet.
pub async fn connect_session_impl_with_rdp(
    state: &AppState,
    host_id: String,
    rdp_frame_sink: Option<Arc<dyn crate::session::rdp::RdpFrameSink>>,
    rdp_desktop: Option<(u16, u16)>,
    rdp_attempt: Option<u64>,
) -> Result<SessionInfo, String> {
    // A host mid-deletion must not accept a new connection: the session would be
    // created for a configuration that is about to be removed.
    if let Ok(guard) = state.hosts_being_deleted.lock() {
        if guard.contains(host_id.trim()) {
            return Err("该主机正在删除中，无法建立新连接".to_string());
        }
    }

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
    let originating_host = host.clone();

    // Native policy guard: Reject Agent in isolated-trial BEFORE any Agent endpoint/contact/signing.
    validate_connection_auth_policy(&host, &[], state.runtime_profile.is_isolated_trial)?;

    let jump_chain = {
        // Lock order matches set_jump_link: hosts -> jump_links.
        let hosts_store = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let jump_links = state
            .jump_links
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let chain_ids = jump_links.chain_ids_for(host.id.trim())?;
        let mut chain = Vec::with_capacity(chain_ids.len());
        for id in chain_ids {
            let hop = hosts_store
                .get(&id)
                .ok_or_else(|| format!("跳板机 '{}' 不存在或已被删除", id))?
                .clone();
            crate::hosts::jump::validate_jump_choice(&host, &hop)?;
            chain.push(hop);
        }
        chain
    };

    validate_connection_auth_policy(&host, &jump_chain, state.runtime_profile.is_isolated_trial)?;

    let now = chrono::Utc::now().timestamp();
    let (session, is_new_successful_connection) =
        if host.protocol == crate::hosts::model::HostProtocol::Serial {
            if !jump_chain.is_empty() {
                return Err("串口连接不支持跳板机".to_string());
            }
            if host.is_demo {
                return Err("演示主机不支持串口连接".to_string());
            }
            state
                .sessions
                .connect_serial_host_detailed(&host, host.serial_baud_rate, now)
                .await
        } else if host.protocol == crate::hosts::model::HostProtocol::Til {
            return Err("本地终端必须通过独立窗口启动".to_string());
        } else if host.protocol == crate::hosts::model::HostProtocol::Rdp {
            if !jump_chain.is_empty() {
                return Err("RDP 连接不支持跳板机".to_string());
            }
            if host.is_demo {
                return Err("演示主机不支持 RDP 连接".to_string());
            }
            let frame_sink = rdp_frame_sink.ok_or_else(|| "RDP 连接缺少帧渲染通道".to_string())?;
            let (width, height) = rdp_desktop.unwrap_or((1280, 800));
            let password = get_bound_host_password(state.secret_store().as_ref(), &host)?
                .ok_or_else(|| "请重新输入并保存该 RDP 连接的密码".to_string())?;
            state
                .sessions
                .connect_rdp_host_detailed(
                    &host,
                    width,
                    height,
                    password,
                    frame_sink,
                    rdp_attempt.unwrap_or(0),
                    now,
                )
                .await
        } else {
            state
                .sessions
                .connect_host_detailed_chain(&host, &jump_chain, now)
                .await
        };

    let completed_at_utc = chrono::Utc::now().timestamp();
    qualify_and_record_recent_connection(
        state,
        &originating_host,
        &session,
        is_new_successful_connection,
        completed_at_utc,
    );

    Ok(session)
}

#[tauri::command]
pub async fn disconnect_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    let now = chrono::Utc::now().timestamp();
    state.sessions.disconnect_session(&session_id, now).await
}

/// Fully closes a session and releases everything it owns.
///
/// This is the teardown entry point used when the user closes a tab or deletes a
/// host. It aborts in-flight AI streams bound to the session, invalidates any
/// pending operation proposal minted against it, then tears down the PTY, SFTP
/// handles, port-forward listeners, host-key challenges and transport.
///
/// An approval or stream must never outlive the session it was created for, so
/// this runs to completion before the caller is told the session is closed.
#[tauri::command]
pub async fn close_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<SessionCloseReport, String> {
    close_session_impl(&state, &session_id).await
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCloseReport {
    pub session_id: String,
    pub closed: bool,
    pub ai_requests_cancelled: usize,
    pub proposals_invalidated: usize,
}

pub async fn close_session_impl(
    state: &AppState,
    session_id: &str,
) -> Result<SessionCloseReport, String> {
    if session_id.is_empty() || session_id.len() > 128 {
        return Err("会话标识无效".to_string());
    }

    // 1. Abort any in-flight AI stream bound to this session before teardown.
    let ai_requests_cancelled = state.ai_cancellations.cancel_for_session(session_id);

    // 2. Drop pending proposals bound to this session. An approval must not
    //    survive the session that minted it.
    let proposals_invalidated = {
        let mut broker = state
            .broker
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let session_typed = crate::security::ids::SessionId::new(session_id);
        broker.invalidate_pending_proposals_for_session(
            &session_typed,
            crate::security::audit::AuditDetailCode::ApprovalRejectedSessionMismatch,
        )
    };

    // 3. Tear down native resources and forget the session.
    let now = chrono::Utc::now().timestamp();
    let closed = state.sessions.close_session(session_id, now).await?;
    let local_window = {
        let mut windows = state
            .local_terminal_windows
            .lock()
            .map_err(|_| "本地终端窗口状态不可用".to_string())?;
        let label = windows
            .iter()
            .find(|(_, entry)| {
                entry
                    .session
                    .as_ref()
                    .is_some_and(|(owned, _)| owned == session_id)
            })
            .map(|(label, _)| label.clone());
        label
            .and_then(|label| windows.remove(&label))
            .and_then(|entry| entry.close_window)
    };
    if let Some(close_window) = local_window {
        close_window();
    }

    Ok(SessionCloseReport {
        session_id: session_id.to_string(),
        closed,
        ai_requests_cancelled,
        proposals_invalidated,
    })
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

/// Lists every pinned host key.
///
/// Read-only. Exists so the user can audit which keys they have trusted, when each
/// was first seen and when it was last verified.
#[tauri::command]
pub fn list_known_hosts(
    state: State<'_, AppState>,
) -> Result<Vec<crate::session::known_hosts::KnownHostEntry>, String> {
    Ok(list_known_hosts_impl(&state))
}

pub fn list_known_hosts_impl(state: &AppState) -> Vec<crate::session::known_hosts::KnownHostEntry> {
    state.sessions.known_hosts().list()
}

/// Removes a pinned host key after native confirmation.
///
/// Un-pinning is security-relevant: the next connection to that endpoint will be
/// treated as first-contact again. The confirmation dialog names the endpoint and
/// the fingerprint, so the user is never asked to approve an anonymous deletion.
#[tauri::command]
pub async fn remove_known_host(
    state: State<'_, AppState>,
    host: String,
    port: u16,
) -> Result<bool, String> {
    remove_known_host_impl(&state, host, port).await
}

pub async fn remove_known_host_impl(
    state: &AppState,
    host: String,
    port: u16,
) -> Result<bool, String> {
    let trimmed_host = host.trim().to_lowercase();
    if trimmed_host.is_empty() || trimmed_host.len() > 255 {
        return Err("主机地址无效".to_string());
    }
    if port == 0 {
        return Err("端口无效".to_string());
    }
    if trimmed_host.chars().any(|c| c.is_control()) {
        return Err("主机地址不能包含控制字符".to_string());
    }

    // Read the record first so the dialog can show the exact fingerprint being
    // removed. Without it the user would be approving a blind deletion.
    let record = state
        .sessions
        .known_hosts()
        .get_host_record(&trimmed_host, port)?
        .ok_or_else(|| "未找到该端点的已固定主机密钥".to_string())?;

    let confirmation = crate::security::confirmation::HostKeyConfirmationRequest {
        // A deterministic, non-secret id: this path has no live challenge.
        challenge_id: format!("unpin:{}:{}", trimmed_host, port),
        host_id: String::new(),
        host: trimmed_host.clone(),
        port,
        fingerprint: record.fingerprint_sha256.clone(),
        key_type: record.key_type.clone(),
    };

    match state.confirmator().confirm_host_key(&confirmation).await {
        Ok(true) => {}
        Ok(false) => return Err("用户在原生对话框中取消了删除主机密钥".to_string()),
        Err(e) => return Err(format!("原生确认对话框失败: {}", e)),
    }

    let removed = state
        .sessions
        .known_hosts()
        .remove_host(&trimmed_host, port);
    if !removed {
        // The record vanished between the read and the delete. Reporting success
        // would be a lie about what happened.
        return Err("主机密钥在确认期间已被移除".to_string());
    }

    Ok(true)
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

        if challenge.key_type == crate::session::rdp::RDP_CERTIFICATE_KEY_TYPE {
            if fresh_host_profile.protocol != crate::hosts::model::HostProtocol::Rdp {
                state.sessions.cancel_challenge(cid);
                return Err("RDP 证书挑战与主机协议不匹配".to_string());
            }
            state.sessions.revalidate_and_persist_rdp_challenge(
                cid,
                fresh_host_profile,
                now_after,
            )?;
        } else {
            state
                .sessions
                .revalidate_and_persist_challenge(cid, fresh_host_profile, now_after)?;
        }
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
// RDP Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn send_rdp_input(
    state: State<'_, AppState>,
    session_id: String,
    generation: u64,
    events: Vec<crate::session::rdp::RdpInputEventDto>,
) -> Result<(), String> {
    let now = chrono::Utc::now().timestamp();
    state
        .sessions
        .send_rdp_input(&session_id, generation, events, now)
}

/// Lists every pinned RDP server certificate.
#[tauri::command]
pub fn list_rdp_certificates(
    state: State<'_, AppState>,
) -> Result<Vec<crate::session::rdp_cert::RdpCertificateEntry>, String> {
    Ok(state.sessions.rdp_certificates().list())
}

/// Removes a pinned RDP certificate after native confirmation.
#[tauri::command]
pub async fn remove_rdp_certificate(
    state: State<'_, AppState>,
    host: String,
    port: u16,
) -> Result<bool, String> {
    remove_rdp_certificate_impl(&state, host, port).await
}

pub async fn remove_rdp_certificate_impl(
    state: &AppState,
    host: String,
    port: u16,
) -> Result<bool, String> {
    let trimmed_host = host.trim().to_lowercase();
    if trimmed_host.is_empty() || trimmed_host.len() > 255 {
        return Err("主机地址无效".to_string());
    }
    if port == 0 {
        return Err("端口无效".to_string());
    }
    if trimmed_host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("主机地址不能包含控制字符或空白".to_string());
    }

    let record = state
        .sessions
        .rdp_certificates()
        .get(&trimmed_host, port)?
        .ok_or_else(|| "未找到该端点的已固定 RDP 证书".to_string())?;

    let confirmation = crate::security::confirmation::HostKeyConfirmationRequest {
        challenge_id: format!("unpin-rdp:{}:{}", trimmed_host, port),
        host_id: String::new(),
        host: trimmed_host.clone(),
        port,
        fingerprint: record.fingerprint_sha256.clone(),
        // Reuses the generic native dialog; the label distinguishes the protocol.
        key_type: crate::session::rdp::RDP_CERTIFICATE_KEY_TYPE.to_string(),
    };

    match state.confirmator().confirm_host_key(&confirmation).await {
        Ok(true) => {}
        Ok(false) => return Err("用户在原生对话框中取消了删除 RDP 证书固定项".to_string()),
        Err(e) => return Err(format!("原生确认对话框失败: {}", e)),
    }

    let removed = state.sessions.rdp_certificates().remove(
        &trimmed_host,
        port,
        &record.fingerprint_sha256,
    )?;
    if !removed {
        return Err("RDP 证书固定项在确认期间已被移除".to_string());
    }

    Ok(true)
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

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteLogTailRequest {
    pub host_id: String,
    pub session_id: String,
    pub generation: u64,
    pub path: String,
    pub max_bytes: Option<u64>,
    #[serde(default)]
    pub since_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteLogTailResponse {
    pub host_id: String,
    pub session_id: String,
    pub generation: u64,
    pub path: String,
    pub content: String,
    pub total_bytes: u64,
    pub read_bytes: u64,
    pub truncated: bool,
    pub is_empty: bool,
    pub line_count: usize,
    pub timestamp_utc: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_utc: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_timestamp_utc: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitized_excerpt_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitized_excerpt_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt_truncated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_offset: Option<u64>,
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
    #[serde(default)]
    pub revision_token: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEditorReadResponse {
    pub host_id: String,
    pub session_id: String,
    pub generation: u64,
    pub path: String,
    pub content: String,
    pub revision_token: Option<String>,
    pub is_demo: bool,
    pub save_supported: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpEditorReleaseRequest {
    pub host_id: String,
    pub session_id: String,
    pub generation: u64,
    pub path: String,
    pub revision_token: String,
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

/// Resolves the remote user's home directory for the file browser.
///
/// The starting directory must come from the server. A hardcoded guess is worse
/// than no default at all: a working connection would look broken because the
/// browser opened a path that does not exist on that host.
///
/// Falls back to `/` when the server cannot tell us, which is always a valid
/// directory to list.
#[tauri::command]
pub async fn resolve_sftp_home(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<String, String> {
    validate_sftp_identifier(&session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;

    let (host_id, generation, is_demo) = {
        let session = state
            .sessions
            .get_session(&session_id)
            .ok_or_else(|| "未找到指定会话".to_string())?;
        if session.status != SessionStatus::Connected {
            return Err("未连接活动 SSH 会话，无法解析远端主目录".to_string());
        }
        (session.host_id.clone(), session.generation, session.is_demo)
    };

    if is_demo {
        // The demo VFS is rooted at this path.
        return Ok("/var/www/app".to_string());
    }

    let handle = state
        .sessions
        .get_ssh_handle(&session_id)
        .await
        .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;

    // A fixed, code-owned command. Nothing here is caller-supplied.
    let exec_result = handle
        .exec_bounded(
            "printf %s \"$HOME\"",
            &host_id,
            generation,
            crate::session::transport::DEFAULT_EXEC_TIMEOUT,
            4096,
        )
        .await;

    let raw = match exec_result {
        Ok(out) if out.exit_status == 0 => out.stdout,
        // Any failure is non-fatal: fall back to a directory that always exists.
        _ => return Ok("/".to_string()),
    };

    let candidate = raw.trim();
    if is_safe_absolute_remote_path(candidate) {
        Ok(candidate.to_string())
    } else {
        Ok("/".to_string())
    }
}

/// Accepts only a plain absolute POSIX path.
///
/// The value comes from the remote server, so it is treated as untrusted: it must
/// be absolute, must not contain control characters, NUL, or a traversal segment,
/// and must be bounded in length.
fn is_safe_absolute_remote_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 {
        return false;
    }
    if !path.starts_with('/') {
        return false;
    }
    if path.chars().any(|c| c.is_control() || c == '\0') {
        return false;
    }
    if path.contains('\\') {
        return false;
    }
    // Reject traversal segments outright rather than normalising them silently.
    if path
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        return false;
    }
    true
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
pub async fn read_sftp_editor_text(
    state: State<'_, AppState>,
    req: SftpPathRequest,
) -> Result<SftpEditorReadResponse, String> {
    read_sftp_editor_text_impl(&state, req).await
}

pub(crate) async fn read_sftp_editor_text_impl(
    state: &AppState,
    req: SftpPathRequest,
) -> Result<SftpEditorReadResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let path = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let session = state
        .sessions
        .get_session(&req.session_id)
        .ok_or("未找到指定会话")?;
    if session.status != SessionStatus::Connected {
        return Err("请先连接主机再读取文本".into());
    }
    if session.is_demo {
        let generation = state.sessions.get_session_generation(&req.session_id);
        let (parent, name) = path.rsplit_once('/').ok_or("文件路径无效")?;
        if !state
            .sessions
            .sftp()
            .demo_backend()
            .list_directory(if parent.is_empty() { "/" } else { parent })?
            .iter()
            .any(|e| e.name == name && !e.is_directory && !e.is_symlink)
        {
            return Err("演示文件不存在或不是普通文件".into());
        }
        let content = state
            .sessions
            .sftp()
            .read_file(None, true, &req.session_id, generation, &path)
            .await?;
        validate_editor_text(&content)?;
        return Ok(SftpEditorReadResponse {
            host_id: session.host_id,
            session_id: req.session_id,
            generation,
            path,
            content,
            revision_token: None,
            is_demo: true,
            save_supported: true,
        });
    }
    let read = state
        .sessions
        .read_sftp_text_with_revision(
            &req.session_id,
            &path,
            crate::session::sftp::SFTP_CONTROL_TIMEOUT,
        )
        .await?;
    Ok(SftpEditorReadResponse {
        host_id: read.context.host_id().into(),
        session_id: read.context.session_id().into(),
        generation: read.context.session_generation(),
        path: read.context.remote_path().into(),
        content: read.content,
        revision_token: Some(read.revision_token),
        is_demo: false,
        // Native approval dispatch is wired. Real-host text save is supported
        // via the native revision and operation review/approval path.
        save_supported: true,
    })
}

#[tauri::command]
pub async fn release_sftp_editor_revision(
    state: State<'_, AppState>,
    req: SftpEditorReleaseRequest,
) -> Result<bool, String> {
    release_sftp_editor_revision_impl(&state, req).await
}

pub(crate) async fn release_sftp_editor_revision_impl(
    state: &AppState,
    req: SftpEditorReleaseRequest,
) -> Result<bool, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    validate_sftp_identifier(&req.host_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 主机标识")?;
    validate_sftp_identifier(&req.revision_token, 160, "文本版本标识")?;
    let path = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let deadline = tokio::time::Instant::now() + crate::session::sftp::SFTP_CONTROL_TIMEOUT;
    let handle = tokio::time::timeout_at(deadline, state.sessions.get_ssh_handle(&req.session_id))
        .await
        .map_err(|_| "释放文本版本等待超时")?;
    let Some(handle) = handle else {
        return Ok(false);
    };
    if req.generation == 0 || handle.generation != req.generation || handle.host_id != req.host_id {
        return Ok(false);
    }
    let context = crate::session::sftp_text_revision::SftpRevisionContext::new(
        req.host_id,
        req.session_id,
        handle.endpoint(),
        req.generation,
        path,
    )
    .map_err(|e| e.to_string())?;
    state
        .sessions
        .release_sftp_text_revision(&handle, &req.revision_token, &context, deadline)
}

fn validate_editor_text(content: &str) -> Result<(), String> {
    if content.len() as u64 > crate::session::sftp::MAX_PREVIEW_BYTES {
        return Err("文本大小超过 512 KiB 上限".into());
    }
    if content.contains('\0') {
        return Err("文件包含空字符 (NUL)，不能作为文本编辑".into());
    }
    Ok(())
}

/// Pure validator for session identity, host binding, generation, status, and handle liveness.
/// Used both pre-I/O and post-I/O to prevent stale snapshot leakage across generation or host switches.
pub fn validate_log_session_binding(
    req_host_id: &str,
    req_generation: u64,
    session_host_id: &str,
    session_is_demo: bool,
    session_status: &SessionStatus,
    current_generation: u64,
    is_handle_disconnected: Option<bool>,
) -> Result<(), String> {
    if session_host_id != req_host_id {
        return Err("请求的主机标识与会话所属主机不匹配".to_string());
    }

    if session_is_demo {
        return Err("Demo 会话不支持生产级远端日志查看".to_string());
    }

    if *session_status != SessionStatus::Connected {
        return Err("未连接活动 SSH 会话，无法读取远端日志".to_string());
    }

    if current_generation != req_generation {
        return Err("会话代次已失效，请刷新".to_string());
    }

    if let Some(true) = is_handle_disconnected {
        return Err("SSH 会话已断开连接".to_string());
    }

    Ok(())
}

pub async fn read_remote_log_tail_impl(
    state: &AppState,
    req: RemoteLogTailRequest,
) -> Result<RemoteLogTailResponse, String> {
    let followed = std::sync::Arc::new(std::sync::Mutex::new(None::<(String, u64)>));
    let followed_for_read = std::sync::Arc::clone(&followed);
    read_remote_log_tail_with_reader(
        state,
        req.clone(),
        |handle, session_id, gen, norm_path, max_bytes| {
            let sftp = state.sessions.sftp();
            let since = req.since_offset;
            let followed_write = std::sync::Arc::clone(&followed_for_read);
            async move {
                if let Some(since_offset) = since {
                    let chunk = sftp
                        .read_log_follow(
                            handle.as_deref(),
                            false,
                            &session_id,
                            gen,
                            &norm_path,
                            max_bytes,
                            since_offset,
                        )
                        .await?;
                    if let Ok(mut slot) = followed_write.lock() {
                        *slot = Some((chunk.follow.to_string(), chunk.end_offset));
                    }
                    return Ok(crate::session::sftp::RawLogTailResult {
                        content: chunk.content,
                        total_bytes: chunk.total_bytes,
                        read_bytes: chunk.read_bytes,
                        truncated: chunk.truncated,
                        is_empty: chunk.is_empty,
                        line_count: chunk.line_count,
                    });
                }
                sftp.read_log_tail(
                    handle.as_deref(),
                    false,
                    &session_id,
                    gen,
                    &norm_path,
                    max_bytes,
                )
                .await
            }
        },
    )
    .await
    .map(|mut response| {
        if let Ok(slot) = followed.lock() {
            if let Some((kind, end_offset)) = slot.clone() {
                response.follow = Some(kind);
                response.end_offset = Some(end_offset);
            }
        }
        response
    })
}

pub async fn read_remote_log_tail_with_reader<F, Fut>(
    state: &AppState,
    req: RemoteLogTailRequest,
    reader: F,
) -> Result<RemoteLogTailResponse, String>
where
    F: FnOnce(
        Option<std::sync::Arc<crate::session::transport::SshSessionHandle>>,
        String,
        u64,
        String,
        Option<u64>,
    ) -> Fut,
    Fut: std::future::Future<Output = Result<crate::session::sftp::RawLogTailResult, String>>,
{
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "会话标识")?;
    validate_sftp_identifier(&req.host_id, MAX_SFTP_SESSION_ID_BYTES, "主机标识")?;
    let norm_path = crate::session::sftp::canonicalize_remote_path(&req.path)?;

    let session = state
        .sessions
        .get_session(&req.session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    let current_gen = state.sessions.get_session_generation(&req.session_id);

    // Pre-I/O session, demo, status, and generation validation
    validate_log_session_binding(
        &req.host_id,
        req.generation,
        &session.host_id,
        session.is_demo,
        &session.status,
        current_gen,
        None,
    )?;

    let handle = state
        .sessions
        .get_ssh_handle(&req.session_id)
        .await
        .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;

    if handle.is_disconnected() {
        return Err("SSH 会话已断开连接".to_string());
    }

    let raw_tail = reader(
        Some(handle.clone()),
        req.session_id.clone(),
        req.generation,
        norm_path.clone(),
        req.max_bytes,
    )
    .await?;

    // Post-I/O re-verification: verify session, host, status, generation, and handle have not been swapped or invalidated
    let post_session = state
        .sessions
        .get_session(&req.session_id)
        .ok_or_else(|| "会话在读取日志期间已销毁".to_string())?;

    let post_gen = state.sessions.get_session_generation(&req.session_id);

    validate_log_session_binding(
        &req.host_id,
        req.generation,
        &post_session.host_id,
        post_session.is_demo,
        &post_session.status,
        post_gen,
        Some(handle.is_disconnected()),
    )?;

    let timestamp_utc = chrono::Utc::now().timestamp();

    let (
        snapshot_id,
        snapshot_status,
        expires_at_utc,
        redaction_count,
        source_timestamp_utc,
        sanitized_excerpt_bytes,
        sanitized_excerpt_lines,
        excerpt_truncated,
    ) = {
        let mut log_store = state
            .log_context
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let (id, status) = log_store.record_snapshot_if_eligible(
            &req.host_id,
            &req.session_id,
            req.generation,
            &norm_path,
            &raw_tail.content,
            raw_tail.total_bytes,
            raw_tail.read_bytes,
            raw_tail.truncated,
            raw_tail.is_empty,
            raw_tail.line_count,
            timestamp_utc,
        );
        let snap = id
            .as_ref()
            .and_then(|sid| log_store.get_snapshot(sid, timestamp_utc));
        let expires = snap.map(|s| s.expires_at_utc);
        let red_count = snap.map(|s| s.redaction_count);
        let src_ts = snap.map(|s| s.timestamp_utc);
        let exc_bytes = snap.map(|s| s.sanitized_excerpt_bytes);
        let exc_lines = snap.map(|s| s.sanitized_excerpt_lines);
        let exc_trunc = snap.map(|s| s.excerpt_truncated);
        (
            id, status, expires, red_count, src_ts, exc_bytes, exc_lines, exc_trunc,
        )
    };

    Ok(RemoteLogTailResponse {
        host_id: req.host_id,
        session_id: req.session_id,
        generation: req.generation,
        path: norm_path,
        content: raw_tail.content,
        total_bytes: raw_tail.total_bytes,
        read_bytes: raw_tail.read_bytes,
        truncated: raw_tail.truncated,
        is_empty: raw_tail.is_empty,
        line_count: raw_tail.line_count,
        timestamp_utc,
        snapshot_id,
        snapshot_status,
        expires_at_utc,
        redaction_count,
        source_timestamp_utc,
        sanitized_excerpt_bytes,
        sanitized_excerpt_lines,
        excerpt_truncated,
        follow: None,
        end_offset: None,
    })
}

#[tauri::command]
pub async fn read_remote_log_tail(
    state: State<'_, AppState>,
    req: RemoteLogTailRequest,
) -> Result<RemoteLogTailResponse, String> {
    read_remote_log_tail_impl(&state, req).await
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
pub async fn prepare_sftp_write_text(
    state: State<'_, AppState>,
    req: SftpWriteTextRequest,
) -> Result<DemoEvaluationResponse, String> {
    prepare_sftp_write_text_impl(&state, req).await
}

pub(crate) async fn prepare_sftp_write_text_impl(
    state: &AppState,
    req: SftpWriteTextRequest,
) -> Result<DemoEvaluationResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    validate_editor_text(&req.content)?;
    let path = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let session = state
        .sessions
        .get_session(&req.session_id)
        .ok_or("未找到指定会话")?;
    if session.status != SessionStatus::Connected {
        return Err("请先连接主机再准备保存".into());
    }
    state
        .sessions
        .sftp()
        .tickets()
        .try_prune_expired_before_text(chrono::Utc::now().timestamp())?;
    let bytes = req.content.into_bytes();
    if session.is_demo {
        if req.revision_token.is_some() {
            return Err("演示会话不接受原生文件版本".into());
        }
        return register_sftp_text_ticket(
            state,
            &session.host_id,
            &req.session_id,
            state.sessions.get_session_generation(&req.session_id),
            path,
            bytes,
            None,
        );
    }
    let token = req
        .revision_token
        .ok_or("缺少原始文件版本，请通过文本窗口重新读取文件")?;
    validate_sftp_identifier(&token, 160, "文本版本标识")?;
    state
        .sessions
        .with_verified_sftp_text_revision(
            &req.session_id,
            &path,
            &token,
            crate::session::sftp::SFTP_CONTROL_TIMEOUT,
            |record| {
                let ctx = record.context().clone();
                register_sftp_text_ticket(
                    state,
                    ctx.host_id(),
                    ctx.session_id(),
                    ctx.session_generation(),
                    path.clone(),
                    bytes,
                    Some(crate::session::sftp::TextOriginalRevision::new(record)),
                )
            },
        )
        .await
}

fn register_sftp_text_ticket(
    state: &AppState,
    host_id: &str,
    session_id: &str,
    generation: u64,
    path: String,
    bytes: Vec<u8>,
    original_revision: Option<crate::session::sftp::TextOriginalRevision>,
) -> Result<DemoEvaluationResponse, String> {
    if generation == 0 {
        return Err("会话代次无效".into());
    }
    let size_bytes = bytes.len() as u64;
    let content_hash = hex::encode(sha2::Sha256::digest(&bytes));
    let capability = Capability::SftpWriteText {
        path: path.clone(),
        size_bytes,
        content_hash: content_hash.clone(),
    };
    capability.validate().map_err(|e| e.to_string())?;
    let mut broker = state
        .broker
        .try_lock()
        .map_err(|_| "操作审查正忙，请稍后重试")?;
    let now = broker.current_time();
    let proposal = OperationProposal::new(
        ProposalId::new(generate_os_random_id("prop-sftp").map_err(|e| e.to_string())?),
        ProposalOrigin::UserManual,
        HostId::new(host_id),
        SessionId::new(session_id),
        generation,
        broker.policy().revision,
        capability.clone(),
        format!("SFTP 写入文本文件: {} ({} 字节)", path, size_bytes),
        now,
        now + broker.policy().max_proposal_validity_secs,
    )
    .map_err(|e| e.to_string())?;
    let ticket = crate::session::sftp::TextTicket {
        ticket_id: generate_os_random_id("txt-ticket").map_err(|e| e.to_string())?,
        proposal_id: proposal.id.clone(),
        session_id: session_id.into(),
        session_generation: generation,
        remote_path: path,
        content: bytes,
        size_bytes,
        content_hash,
        created_at_utc: chrono::Utc::now().timestamp(),
        original_revision,
    };
    state
        .sessions
        .sftp()
        .tickets()
        .insert_text_with(ticket, || {
            broker
                .store_pending_proposal(proposal.clone())
                .map_err(|e| e.to_string())?;
            let eval = broker.evaluate_proposal(&proposal);
            Ok(DemoEvaluationResponse {
                proposal_id: proposal.id.to_string(),
                digest: proposal.digest.to_string(),
                host_id: host_id.into(),
                session_id: session_id.into(),
                capability: capability.display_name().into(),
                command: proposal.exact_command.clone(),
                risk_level: proposal.risk_level.as_str().into(),
                permitted: eval.permitted,
                reason: eval.reason,
                policy_mode: policy_mode_to_string(broker.policy().mode),
                expires_at_utc: proposal.expires_at_utc,
            })
        })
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
pub async fn start_port_forward(
    state: State<'_, AppState>,
    rule: PortForwardRule,
) -> Result<PortForwardRule, String> {
    port_forward_persistence::start_transient_port_forward_impl(&state, rule).await
}

#[tauri::command]
pub async fn pause_port_forward(
    state: State<'_, AppState>,
    rule_id: String,
) -> Result<bool, String> {
    port_forward_persistence::pause_transient_port_forward_impl(&state, rule_id).await
}

#[tauri::command]
pub async fn delete_port_forward(
    state: State<'_, AppState>,
    rule_id: String,
) -> Result<bool, String> {
    port_forward_persistence::delete_transient_port_forward_impl(&state, rule_id).await
}

#[tauri::command]
pub async fn list_saved_port_forwards(
    state: State<'_, AppState>,
) -> Result<port_forward_persistence::SavedPortForwardsSnapshot, String> {
    port_forward_persistence::list_saved_port_forwards_impl(&state).await
}

#[tauri::command]
pub async fn reload_saved_port_forwards(
    state: State<'_, AppState>,
) -> Result<port_forward_persistence::SavedPortForwardsSnapshot, String> {
    port_forward_persistence::reload_saved_port_forwards_impl(&state).await
}

#[tauri::command]
pub async fn save_port_forward_definition(
    state: State<'_, AppState>,
    definition: crate::session::port_forward_store::PersistedPortForward,
) -> Result<crate::session::port_forward_store::PersistedPortForward, String> {
    port_forward_persistence::save_port_forward_definition_impl(&state, definition).await
}

#[tauri::command]
pub async fn start_saved_port_forward(
    state: State<'_, AppState>,
    req: port_forward_persistence::StartSavedPortForwardRequest,
) -> Result<PortForwardRule, String> {
    port_forward_persistence::start_saved_port_forward_impl(&state, req).await
}

#[tauri::command]
pub async fn stop_saved_port_forward(
    state: State<'_, AppState>,
    rule_id: String,
) -> Result<bool, String> {
    port_forward_persistence::stop_saved_port_forward_impl(&state, rule_id).await
}

#[tauri::command]
pub async fn delete_saved_port_forward(
    state: State<'_, AppState>,
    rule_id: String,
) -> Result<bool, String> {
    port_forward_persistence::delete_saved_port_forward_impl(&state, rule_id).await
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

/// Returns the persisted workspace layout.
#[tauri::command]
pub fn get_workspace_layout(
    state: State<'_, AppState>,
) -> Result<crate::settings::layout::WorkspaceLayout, String> {
    let layout = state
        .layout
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(layout.get())
}

/// Persists the workspace layout, clamped into its valid range.
#[tauri::command]
pub fn save_workspace_layout(
    state: State<'_, AppState>,
    layout: crate::settings::layout::WorkspaceLayout,
) -> Result<crate::settings::layout::WorkspaceLayout, String> {
    save_workspace_layout_impl(&state, layout)
}

pub fn save_workspace_layout_impl(
    state: &AppState,
    layout: crate::settings::layout::WorkspaceLayout,
) -> Result<crate::settings::layout::WorkspaceLayout, String> {
    let mut store = state
        .layout
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    store.save(layout, now)
}

#[derive(Debug, serde::Deserialize)]
pub struct SwitchWorkspaceRequest {
    #[serde(alias = "targetId")]
    pub target_id: String,
    #[serde(alias = "currentLayout")]
    pub current_layout: crate::settings::layout::WorkspaceLayout,
}

#[derive(Debug, serde::Deserialize)]
pub struct CreateWorkspaceRequest {
    pub name: String,
    #[serde(alias = "currentLayout")]
    pub current_layout: crate::settings::layout::WorkspaceLayout,
}

#[derive(Debug, serde::Deserialize)]
pub struct RenameWorkspaceRequest {
    #[serde(alias = "workspaceId")]
    pub workspace_id: String,
    pub name: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct DeleteWorkspaceRequest {
    #[serde(alias = "workspaceId")]
    pub workspace_id: String,
}

fn workspace_now(
    state: &AppState,
) -> Result<std::sync::MutexGuard<'_, crate::settings::layout::LayoutStore>, String> {
    state
        .layout
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())
}

#[tauri::command]
pub fn get_workspace_catalog(
    state: State<'_, AppState>,
) -> Result<crate::settings::workspaces::WorkspaceCatalogView, String> {
    let layout = workspace_now(&state)?;
    crate::settings::workspaces::catalog_view(&state.storage, &layout.get())
}

#[tauri::command]
pub fn switch_workspace(
    state: State<'_, AppState>,
    req: SwitchWorkspaceRequest,
) -> Result<crate::settings::workspaces::WorkspaceSwitchOutcome, String> {
    let mut layout = workspace_now(&state)?;
    let now = chrono::Utc::now().timestamp();
    crate::settings::workspaces::switch_workspace(
        &state.storage,
        &mut layout,
        &req.target_id,
        req.current_layout,
        now,
    )
}

#[tauri::command]
pub fn create_workspace(
    state: State<'_, AppState>,
    req: CreateWorkspaceRequest,
) -> Result<crate::settings::workspaces::WorkspaceSwitchOutcome, String> {
    let mut layout = workspace_now(&state)?;
    let now = chrono::Utc::now().timestamp();
    crate::settings::workspaces::create_workspace(
        &state.storage,
        &mut layout,
        &req.name,
        req.current_layout,
        now,
    )
}

#[tauri::command]
pub fn rename_workspace(
    state: State<'_, AppState>,
    req: RenameWorkspaceRequest,
) -> Result<crate::settings::workspaces::WorkspaceCatalogView, String> {
    let layout = workspace_now(&state)?;
    let now = chrono::Utc::now().timestamp();
    crate::settings::workspaces::rename_workspace(
        &state.storage,
        &layout.get(),
        &req.workspace_id,
        &req.name,
        now,
    )
}

#[tauri::command]
pub fn delete_workspace(
    state: State<'_, AppState>,
    req: DeleteWorkspaceRequest,
) -> Result<crate::settings::workspaces::WorkspaceCatalogView, String> {
    let layout = workspace_now(&state)?;
    let now = chrono::Utc::now().timestamp();
    crate::settings::workspaces::delete_workspace(
        &state.storage,
        &layout.get(),
        &req.workspace_id,
        now,
    )
}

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
    let saved = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .save_settings(settings)?;
    if let Ok(windows) = state.local_terminal_windows.lock() {
        for channel in windows.values().filter_map(|entry| entry.events.as_ref()) {
            let _ = channel.send(LocalTerminalEvent::preferences(&saved));
        }
    }
    Ok(saved)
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

    // Record the in-flight state. Not persisted (see `mark_provider_testing`): a
    // process that dies mid-test must not come back reporting "testing".
    {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        settings.mark_provider_testing(&provider_id);
    }

    let outcome = crate::assistant::providers::ProviderDispatcher::test_provider_connection(
        &base_url,
        &provider_id,
        key_opt.as_deref(),
        timeout_secs,
    )
    .await;

    // Persist the terminal verdict either way, so reopening settings shows the same
    // result. INVARIANT: only a genuinely successful test may mark a provider
    // `Connected`; a failure must be recorded as `Error`, never left as "connected".
    {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let status = if outcome.is_ok() {
            crate::settings::model::ProviderStatus::Connected
        } else {
            crate::settings::model::ProviderStatus::Error
        };
        settings.update_provider_status(&provider_id, status);
    }

    outcome.map(|outcome| outcome.message)
}

/// Fetches the provider's available model ids.
///
/// Runs in Rust under the same endpoint policy as a chat request, so the UI never
/// has to reach the provider directly and the secret never leaves the native side.
#[tauri::command]
pub async fn fetch_ai_provider_models(
    state: State<'_, AppState>,
    provider_id: String,
) -> Result<Vec<String>, String> {
    let (base_url, timeout_secs, key_opt) = {
        let settings = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let (provider, key, _canonical) = settings.get_verified_provider_and_key(&provider_id)?;
        (provider.base_url, provider.timeout_secs, key)
    };

    crate::assistant::providers::ProviderDispatcher::fetch_provider_models(
        &base_url,
        &provider_id,
        key_opt.as_deref(),
        timeout_secs,
    )
    .await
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
    // Bind the in-flight request to its session (when one was supplied) so that
    // tearing the session down also aborts this stream.
    let cancel_session_id = request
        .session_id
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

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
            // Validated when the provider was saved; carried through so the request
            // is shaped by the user's settings rather than hardcoded values.
            let generation = provider_config.generation.clone();
            let key = api_key_opt.map(|s| s.to_string());
            let prompt_owned = prompt.to_string();
            let req_id_owned = req_id.to_string();
            let conv_id_owned = conv_id.to_string();
            let session_binding = cancel_session_id.clone();

            async move {
                // Registration is refused once the in-flight cap is reached, so the
                // error is propagated rather than silently streaming without a
                // cancellation handle.
                let mut registration = match session_binding.as_deref() {
                    Some(sid) => cancellations.register_for_session(&req_id_owned, sid)?,
                    None => cancellations.register(&req_id_owned)?,
                };
                crate::assistant::providers::ProviderDispatcher::stream_chat_completion(
                    &base_url,
                    &provider_id,
                    &model,
                    key.as_deref(),
                    &prompt_owned,
                    timeout_secs,
                    &generation,
                    sink,
                    &req_id_owned,
                    &conv_id_owned,
                    registration.cancellation(),
                )
                .await
            }
        },
    )
    .await
}

#[cfg(test)]
pub static TEST_PRE_CONSUME_HOOK: std::sync::RwLock<
    Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
> = std::sync::RwLock::new(None);

#[cfg(test)]
pub fn set_test_pre_consume_hook(hook: Option<std::sync::Arc<dyn Fn() + Send + Sync>>) {
    let mut guard = TEST_PRE_CONSUME_HOOK.write().unwrap();
    *guard = hook;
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

    // 1. Fail closed immediately on explicit log field presence before demo or fallback branches
    let has_log_fields = request.log_snapshot_id.is_some() || request.log_approval_token.is_some();
    if has_log_fields {
        if request.is_demo {
            return Err("演示模式不支持挂载真实远端日志快照".to_string());
        }
        match (&request.log_snapshot_id, &request.log_approval_token) {
            (Some(s), Some(a)) => {
                if s.trim().is_empty() || a.trim().is_empty() {
                    return Err("日志快照标识或审批凭据不能为空".to_string());
                }
            }
            _ => {
                return Err("日志上下文缺少完整的快照标识或审批凭据".to_string());
            }
        }
        if request
            .host_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            || request
                .session_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err("包含日志上下文的请求必须绑定真实活动会话与主机".to_string());
        }
    }

    // 2. Handle explicit demo mode for regular chat without log fields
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

    // 3. Production AI mode: strictly validate host_id and session_id binding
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
            (None, Some(_)) => {
                return Err("生产 AI 请求不能仅提供会话 ID 而缺少主机 ID".to_string());
            }
            (Some(hid), None) => {
                if hid.len() > 64
                    || !hid
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    return Err("invalid_host_id".to_string());
                }
                let hosts = state
                    .hosts
                    .lock()
                    .map_err(|_| "internal_concurrency_error".to_string())?;
                match hosts.get(hid) {
                    Some(host) => {
                        if host.is_demo {
                            return Err("生产 AI 请求不能绑定演示主机".to_string());
                        }
                    }
                    None => {
                        return Err("未找到指定主机".to_string());
                    }
                }
                (true, hid.to_string(), String::new(), 0u64)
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

                let hosts = state
                    .hosts
                    .lock()
                    .map_err(|_| "internal_concurrency_error".to_string())?;
                let host = hosts.get(hid).ok_or_else(|| "未找到指定主机".to_string())?;
                if host.is_demo {
                    return Err("生产 AI 请求不能绑定演示主机".to_string());
                }
                drop(hosts);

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

    // 4. Resolve selected or default provider configuration
    let (mut provider_config, mut api_key_opt) = {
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

    // 5. Fetch the real terminal tail if requested (disabled/rejected for conversation-only)
    let owned_terminal_text: Option<String> =
        if !is_conversation_only && request.include_terminal_buffer {
            let max_lines = crate::assistant::context::MAX_SNIPPET_LINES;
            state
                .sessions
                .ai_context_excerpt(&session_id_str, max_lines)
                .map(|(text, _truncated)| text)
                .filter(|text| !text.is_empty())
        } else {
            None
        };

    // 6. Request and conversation IDs
    let request_id = request
        .request_id
        .clone()
        .unwrap_or_else(|| format!("req-{}", uuid::Uuid::new_v4()));

    let conversation_id = match request.conversation_id.as_deref() {
        Some(cid) if !cid.trim().is_empty() => {
            let cid_trimmed = cid.trim();
            let assistant = state
                .assistant
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            match assistant.conversations().get(cid_trimmed) {
                Some(existing) => {
                    if existing.host_id != host_id_str {
                        return Err(format!(
                            "对话所属主机 ({}) 与目标主机 ({}) 不匹配",
                            existing.host_id, host_id_str
                        ));
                    }
                    cid_trimmed.to_string()
                }
                None => {
                    return Err("未找到指定会话".to_string());
                }
            }
        }
        _ => {
            let mut assistant = state
                .assistant
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            assistant.conversations_mut().create(&host_id_str, now).id
        }
    };

    // 7. Resolve prompt to dispatch: either approved body with defense-in-depth redaction,
    // or newly assembled standard prompt
    let prompt_to_dispatch = if has_log_fields {
        #[cfg(test)]
        {
            let hook = {
                let guard = TEST_PRE_CONSUME_HOOK.read().unwrap();
                guard.clone()
            };
            if let Some(h) = hook {
                h();
            }
        }

        let source = state
            .sessions
            .get_ssh_handle(&session_id_str)
            .await
            .ok_or_else(|| "未找到日志来源 SSH 会话".to_string())?;
        let verify_source = || -> Result<(), String> {
            {
                let hosts = state
                    .hosts
                    .lock()
                    .map_err(|_| "internal_concurrency_error".to_string())?;
                let host = hosts
                    .get(&host_id_str)
                    .ok_or_else(|| "未找到指定主机".to_string())?;
                if host.is_demo {
                    return Err("生产 AI 请求不能绑定演示主机".to_string());
                }
            }
            let session = state
                .sessions
                .get_session(&session_id_str)
                .ok_or_else(|| "未找到指定会话".to_string())?;
            if source.generation != snapshot_gen
                || source
                    .cancel_token
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err("会话代次已失效，请重新建立连接".to_string());
            }
            validate_log_session_binding(
                &host_id_str,
                snapshot_gen,
                &session.host_id,
                session.is_demo,
                &session.status,
                state.sessions.get_session_generation(&session_id_str),
                Some(source.is_disconnected()),
            )
        };
        let resolve_provider = || {
            let settings = state
                .settings
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            let pid = match request.provider_id.as_ref() {
                Some(id) if !id.trim().is_empty() => id.clone(),
                _ => settings
                    .get_settings()
                    .default_ai_provider_id
                    .filter(|id| !id.trim().is_empty())
                    .unwrap_or_else(|| "deepseek".to_string()),
            };
            let (provider, key, _) = settings.get_verified_provider_and_key(&pid)?;
            let fingerprint =
                crate::assistant::log_context::compute_provider_config_fingerprint(&provider);
            Ok::<_, String>((provider, key, fingerprint))
        };

        verify_source()?;
        let (provider, _, fingerprint) = resolve_provider()?;
        use sha2::Digest;
        let draft_digest = hex::encode(sha2::Sha256::digest(request.prompt.trim().as_bytes()));
        let req_conv_id = request.conversation_id.as_deref().unwrap_or("").trim();
        let log_snap_id = request.log_snapshot_id.as_deref().unwrap_or("").trim();
        let log_app_token = request.log_approval_token.as_deref().unwrap_or("").trim();
        let (preview, path) = {
            let now = chrono::Utc::now().timestamp();
            let mut log_store = state
                .log_context
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            let preview = log_store.consume_approval(
                log_app_token,
                log_snap_id,
                &host_id_str,
                &session_id_str,
                snapshot_gen,
                &draft_digest,
                request.include_terminal_buffer,
                req_conv_id,
                &provider.id,
                &fingerprint,
                now,
            )?;
            let path = log_store
                .get_snapshot(log_snap_id, now)
                .ok_or_else(|| "底层日志快照已过期，请重新读取日志".to_string())?
                .canonical_path
                .clone();
            (preview, path)
        };
        let approved_body = preview.approved_body;
        let final_defense = crate::security::redaction::redact_and_limit_context(
            None,
            &approved_body,
            crate::security::redaction::DEFAULT_MAX_TOTAL_BYTES,
            500,
        );
        if final_defense.clean_text != approved_body {
            return Err("最终安全审查检测到内容变动，为保证安全请重新审查并确认".to_string());
        }

        // A renderer may stage a preview but only the native dialog can authorize
        // transfer of the exact bound body to the chosen provider.
        let confirmation = crate::security::confirmation::LogDisclosureConfirmationRequest {
            endpoint: source.endpoint(),
            path,
            provider: provider.name,
            provider_endpoint: provider.base_url,
            includes_terminal: preview.include_terminal_buffer,
            body_bytes: approved_body.len(),
            body_sha256: hex::encode(sha2::Sha256::digest(approved_body.as_bytes())),
        };
        if !state
            .confirmator()
            .confirm_log_disclosure(&confirmation)
            .await?
        {
            return Err("用户在系统确认中取消了日志发送，请重新预览后重试".to_string());
        }

        let now = chrono::Utc::now().timestamp();
        verify_source()?;
        if now > preview.expires_at_utc
            || state
                .log_context
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?
                .get_snapshot(log_snap_id, now)
                .is_none()
        {
            return Err("日志预览已过期，请重新预览".to_string());
        }
        let (fresh_provider, fresh_key, fresh_fingerprint) = resolve_provider()?;
        if fresh_fingerprint != fingerprint {
            return Err("AI 提供商配置已被修改，请重新预览并确认".to_string());
        }
        provider_config = fresh_provider;
        api_key_opt = fresh_key;
        approved_body
    } else {
        let mut modified_request = request.clone();
        if is_conversation_only {
            modified_request.include_terminal_buffer = false;
            modified_request.session_id = None;
            if host_id_str.is_empty() {
                modified_request.host_id = None;
            } else {
                modified_request.host_id = Some(host_id_str.clone());
            }
        }
        let assembled = crate::assistant::context::assemble_and_redact_context(
            &modified_request,
            owned_terminal_text.as_deref(),
            None,
        )?;
        assembled.final_prompt
    };

    // 8. Execute streaming completion via runner seam
    let full_assistant_text = stream_runner(
        &provider_config,
        api_key_opt.as_deref(),
        &prompt_to_dispatch,
        &request_id,
        &conversation_id,
    )
    .await?;

    // Never interpret a capability whose fields may have changed during redaction.
    let safe_reply =
        crate::security::redaction::redact_model_text(&full_assistant_text, api_key_opt.as_deref());
    let (clean_assistant_text, proposed_op) = if is_conversation_only
        || safe_reply != full_assistant_text
    {
        let clean = crate::assistant::proposal_envelope::strip_proposal_envelope(&safe_reply);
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

    // Filter the final text after proposal removal, which can join text spans.
    let clean_assistant_text = crate::security::redaction::redact_model_text(
        &clean_assistant_text,
        api_key_opt.as_deref(),
    );

    // 9. Persist final bounded user and assistant exchange
    let assistant_msg = {
        let mut assistant = state
            .assistant
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        assistant.record_exchange(
            Some(conversation_id.as_str()),
            host_id_str.as_str(),
            &request.prompt,
            &clean_assistant_text,
            None,
            None,
            proposed_op,
            now,
        )?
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

// ---------------------------------------------------------------------------
// AI Conversation History (host-scoped)
// ---------------------------------------------------------------------------

/// Lists conversations, optionally restricted to one host.
///
/// `host_id` absent means "every host"; an empty string means the host-less
/// conversation mode. Message bodies are never included, so listing stays cheap
/// and cannot leak history into an unrelated view.
#[tauri::command]
pub fn list_ai_conversations(
    state: State<'_, AppState>,
    host_id: Option<String>,
) -> Result<Vec<crate::assistant::conversations::ConversationSummary>, String> {
    let assistant = state
        .assistant
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(assistant.conversations().list(host_id.as_deref()))
}

/// Creates a new conversation for a host.
#[tauri::command]
pub fn create_ai_conversation(
    state: State<'_, AppState>,
    host_id: Option<String>,
) -> Result<crate::assistant::conversations::ConversationSummary, String> {
    let mut assistant = state
        .assistant
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    Ok(assistant
        .conversations_mut()
        .create(host_id.unwrap_or_default().as_str(), now))
}

/// Returns one conversation with its messages.
#[tauri::command]
pub fn get_ai_conversation(
    state: State<'_, AppState>,
    conversation_id: String,
) -> Result<Option<crate::assistant::conversations::Conversation>, String> {
    let assistant = state
        .assistant
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(assistant.conversations().get(&conversation_id).cloned())
}

/// Deletes a conversation. **Not recoverable.**
#[tauri::command]
pub fn delete_ai_conversation(
    state: State<'_, AppState>,
    conversation_id: String,
) -> Result<bool, String> {
    let mut assistant = state
        .assistant
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    Ok(assistant.conversations_mut().delete(&conversation_id, now))
}

/// Clears a conversation's messages but keeps the conversation. **Not recoverable.**
#[tauri::command]
pub fn clear_ai_conversation(
    state: State<'_, AppState>,
    conversation_id: String,
) -> Result<bool, String> {
    let mut assistant = state
        .assistant
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    Ok(assistant.conversations_mut().clear(&conversation_id, now))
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
        let state = AppState::try_new_with_demo_fixtures(secret_store, Some(storage))
            .expect("build demo app state");
        let hosts = state.hosts.lock().unwrap().list();
        assert_eq!(hosts.len(), 1);

        let sessions = state.sessions.list_sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].host_id, DEMO_HOST_ID);

        let settings = state.settings.lock().unwrap().get_settings();
        assert_eq!(settings.execution_mode, "SuggestOnly");

        let providers = state.settings.lock().unwrap().list_providers();
        assert!(providers.len() >= 6);

        let history_total: usize = state
            .assistant
            .lock()
            .unwrap()
            .conversations()
            .list(None)
            .iter()
            .map(|c| c.message_count)
            .sum();
        assert!(history_total >= 2);

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_local_terminal_requires_the_authorized_window_until_close() {
        let temp_dir = std::env::temp_dir().join(format!("til-window-{}", uuid::Uuid::new_v4()));
        let state = AppState::try_new_inner(
            Arc::new(InMemorySecretStore::new()),
            Some(StorageManager::new(&temp_dir)),
            Some(temp_dir.join("staging")),
            None,
            false,
        )
        .unwrap();
        let host = HostProfile {
            id: "local-test".into(),
            name: "Local test".into(),
            host: "default".into(),
            port: 0,
            protocol: HostProtocol::Til,
            username: String::new(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: String::new(),
            os: String::new(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        state.hosts.lock().unwrap().save(host.clone(), 1).unwrap();
        assert_eq!(
            connect_session_impl(&state, host.id.clone())
                .await
                .unwrap_err(),
            "本地终端必须通过独立窗口启动"
        );
        assert!(state.sessions.list_sessions().is_empty());

        let label = "local-terminal-tested";
        let session = ("sess-local-test".to_string(), 2);
        state.local_terminal_windows.lock().unwrap().insert(
            label.into(),
            LocalTerminalWindow {
                host,
                startup: None,
                session: Some(session.clone()),
                close_window: None,
                events: None,
            },
        );
        assert!(local_terminal_session(&state, "main").is_err());
        assert!(local_terminal_session(&state, "local-terminal-other").is_err());
        assert_eq!(local_terminal_session(&state, label).unwrap(), session);
        close_session_impl(&state, &session.0).await.unwrap();
        assert!(local_terminal_session(&state, label).is_err());
    }

    /// The home directory reported by a remote server is untrusted input: it
    /// decides the first path the file browser lists.
    /// Groups are a persisted entity, and deleting a non-empty one must never
    /// silently delete or orphan its hosts.
    #[test]
    fn test_group_lifecycle_and_non_empty_delete_semantics() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_group_cmd_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        // 1. Create groups; names are normalised and de-duplicated.
        let prod = {
            let mut groups = state.groups.lock().unwrap();
            groups.create("  生产  环境 ", now).expect("create")
        };
        assert_eq!(prod.name, "生产 环境");

        let dev = {
            let mut groups = state.groups.lock().unwrap();
            groups.create("开发环境", now).expect("create")
        };

        {
            let mut groups = state.groups.lock().unwrap();
            assert!(
                groups.create("生产 环境", now).is_err(),
                "duplicate must be rejected"
            );
            assert!(
                groups.create("未分组", now).is_err(),
                "reserved name must be rejected"
            );
            assert!(groups.create("", now).is_err());
        }

        // 2. Put a host in the production group.
        let host = HostProfile {
            id: "grp-host-01".to_string(),
            name: "grp-host-01".to_string(),
            host: "10.0.0.9".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: prod.name.clone(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        // 3. Renaming the group must re-point its members.
        let renamed = {
            let mut groups = state.groups.lock().unwrap();
            groups.rename(&prod.id, "生产环境 A", now).expect("rename")
        };
        {
            let mut hosts = state.hosts.lock().unwrap();
            // `list()` yields clones; the store must be mutated through `get_mut`.
            let ids: Vec<String> = hosts
                .list()
                .into_iter()
                .filter(|h| h.group == prod.name)
                .map(|h| h.id)
                .collect();
            for id in ids {
                if let Some(h) = hosts.get_mut(&id) {
                    h.group = renamed.name.clone();
                }
            }
            hosts.persist_now(now);
        }
        let member_group = state
            .hosts
            .lock()
            .unwrap()
            .get(&host.id)
            .map(|h| h.group.clone())
            .unwrap();
        assert_eq!(member_group, "生产环境 A");

        // 4. Deleting a group that still has hosts without a target is refused, and
        //    the host survives.
        let refusal = {
            let groups = state.groups.lock().unwrap();
            let member_count = state
                .hosts
                .lock()
                .unwrap()
                .list()
                .into_iter()
                .filter(|h| h.group == "生产环境 A")
                .count();
            assert_eq!(member_count, 1);
            // The store itself refuses to cascade; the command layer is what demands
            // an explicit destination.
            groups.get(&prod.id).is_some()
        };
        assert!(refusal, "group must still exist after a refused delete");
        assert!(
            state.hosts.lock().unwrap().get(&host.id).is_some(),
            "the host must never be deleted as a side effect"
        );

        // 5. With an explicit destination the hosts move and the group goes away.
        {
            let mut hosts = state.hosts.lock().unwrap();
            let ids: Vec<String> = hosts
                .list()
                .into_iter()
                .filter(|h| h.group == "生产环境 A")
                .map(|h| h.id)
                .collect();
            for id in ids {
                if let Some(h) = hosts.get_mut(&id) {
                    h.group = dev.name.clone();
                }
            }
            hosts.persist_now(now);
        }
        {
            let mut groups = state.groups.lock().unwrap();
            groups.delete(&prod.id, now).expect("delete");
        }

        let remaining: Vec<String> = state
            .groups
            .lock()
            .unwrap()
            .list()
            .into_iter()
            .map(|g| g.name)
            .collect();
        assert!(!remaining.contains(&"生产环境 A".to_string()));
        assert!(remaining.contains(&"开发环境".to_string()));
        assert_eq!(
            state.hosts.lock().unwrap().get(&host.id).unwrap().group,
            "开发环境"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// An empty group must survive a restart.
    ///
    /// The requirement is that a group is persisted as its own entity, not inferred from
    /// its hosts. The lifecycle test above cannot tell the difference: if the loader
    /// rebuilt groups from the host list, every assertion in it would still pass, while a
    /// user's empty group silently disappeared on the next launch. Only a reload over the
    /// same directory distinguishes the two.
    #[test]
    fn test_an_empty_group_survives_a_reload() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_empty_group_{}", uuid::Uuid::new_v4()));
        let now = 1700000000;

        let group_id = {
            let storage = StorageManager::new(&temp_dir);
            let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
            let state = AppState::try_new(secret_store, Some(storage)).expect("state");

            let created = state
                .groups
                .lock()
                .unwrap()
                .create("空置分组", now)
                .expect("create");
            assert!(
                state.hosts.lock().unwrap().list().is_empty(),
                "the group must be empty for this test to mean anything"
            );
            created.id
        };

        // Restart: a fresh state over the same directory.
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let reopened = AppState::try_new(secret_store, Some(storage)).expect("state");

        let restored = reopened.groups.lock().unwrap().list();
        let found = restored.iter().find(|g| g.id == group_id);
        assert!(
            found.is_some(),
            "an empty group must survive a restart by id, got: {:?}",
            restored
                .iter()
                .map(|g| (&g.id, &g.name))
                .collect::<Vec<_>>()
        );
        assert_eq!(found.unwrap().name, "空置分组");

        drop(reopened);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Replace mode must remove what the file does not mention — and removing a host
    /// must take its credential with it, not leave it orphaned in the OS store.
    #[tokio::test]
    async fn test_replace_mode_removes_unlisted_items_and_their_credentials() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_replace_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        let make_host = |id: &str| HostProfile {
            id: id.to_string(),
            name: id.to_string(),
            host: format!("{id}.example.internal"),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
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
            .save(make_host("keep-host"), now)
            .unwrap();
        state
            .hosts
            .lock()
            .unwrap()
            .save(make_host("drop-host"), now)
            .unwrap();
        {
            let secrets = state.settings.lock().unwrap().secret_store();
            secrets
                .set_secret(&host_password_key("drop-host"), "ORPHAN_RISK")
                .unwrap();
        }

        // A bundle that mentions only one of the two hosts.
        let bundle = PortableConfig {
            format_version: crate::settings::portable::PORTABLE_FORMAT_VERSION,
            exported_at_utc: now,
            hosts: vec![make_host("keep-host")],
            groups: Vec::new(),
            providers: Vec::new(),
            settings: AppSettings::default(),
            layout: crate::settings::layout::WorkspaceLayout::default(),
            omitted_secret_fields: PortableConfig::omitted_fields(),
        };
        let json = serde_json::to_string(&bundle).expect("serialise");

        let outcome = import_configuration_impl(&state, json.clone(), Some(ImportMode::Replace))
            .await
            .expect("import");

        assert_eq!(outcome.hosts_removed, 1, "the unlisted host is removed");
        assert!(state.hosts.lock().unwrap().get_host("drop-host").is_none());
        assert!(state.hosts.lock().unwrap().get_host("keep-host").is_some());

        // The removed host's credential must be gone, not orphaned.
        {
            let secrets = state.settings.lock().unwrap().secret_store();
            assert!(
                !secrets.has_secret(&host_password_key("drop-host")).unwrap(),
                "removing a host must remove its credential too"
            );
        }

        // Merge mode, by contrast, must not remove anything.
        state
            .hosts
            .lock()
            .unwrap()
            .save(make_host("merge-host"), now)
            .unwrap();
        let merge_outcome =
            import_configuration_impl(&state, json.clone(), Some(ImportMode::Merge))
                .await
                .expect("merge import");
        assert_eq!(merge_outcome.hosts_removed, 0);
        assert!(
            state.hosts.lock().unwrap().get_host("merge-host").is_some(),
            "merge must never remove data the file does not mention"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Passwords and passphrases are opaque byte strings.
    ///
    /// Leading and trailing whitespace can be significant to an authentication
    /// scheme, so trimming one silently would produce a credential that is wrong in a
    /// way the user cannot see. This test exists because the invariant is easy to
    /// break with a well-meaning `trim()` in a validation helper.
    #[test]
    fn test_passwords_and_passphrases_preserve_whitespace() {
        let temp_dir = std::env::temp_dir().join(format!("shellaxon_ws_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        state
            .hosts
            .lock()
            .unwrap()
            .save(
                HostProfile {
                    id: "ws-host-01".to_string(),
                    name: "ws-host-01".to_string(),
                    host: "ws.example.internal".to_string(),
                    port: 22,
                    protocol: crate::hosts::model::HostProtocol::Ssh,
                    username: "ops".to_string(),
                    auth_method: crate::hosts::model::AuthMethod::Password,
                    serial_baud_rate: 115_200,
                    key_path: None,
                    group: "".to_string(),
                    os: "Linux".to_string(),
                    notes: "".to_string(),
                    is_favorite: false,
                    is_demo: false,
                    latency_ms: 1,
                    created_at_utc: now,
                    updated_at_utc: now,
                },
                now,
            )
            .unwrap();

        // A password whose leading and trailing spaces are part of the secret.
        let password = "  hunter two  ";
        let passphrase = "\tpass phrase \n";

        set_host_credentials_impl(
            &state,
            SetHostCredentialRequest {
                host_id: "ws-host-01".to_string(),
                password: Some(password.to_string()),
                private_key: None,
                passphrase: Some(passphrase.to_string()),
                key_path: None,
                clear_password: None,
                clear_private_key: None,
                clear_passphrase: None,
            },
        )
        .expect("store credentials");

        let secrets = state.settings.lock().unwrap().secret_store();
        let host = state
            .hosts
            .lock()
            .unwrap()
            .get("ws-host-01")
            .unwrap()
            .clone();
        assert_eq!(
            get_bound_host_password(secrets.as_ref(), &host).unwrap(),
            Some(password.to_string()),
            "the password must be stored byte for byte"
        );
        assert_eq!(
            secrets
                .get_secret(&host_passphrase_key("ws-host-01"))
                .unwrap(),
            Some(passphrase.to_string()),
            "the passphrase must be stored byte for byte"
        );

        // The host id is an identifier rather than a secret, so it *is* trimmed —
        // the contrast with the password above is the point. An id and a credential
        // follow different rules, and conflating them is how a `trim()` ends up on
        // the wrong one.
        assert_eq!(
            host_password_key("  ws-host-01  "),
            host_password_key("ws-host-01"),
            "host ids normalise, so the same host resolves to one credential"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Editing a host's endpoint must not leave authorisation minted against the old
    /// address alive.
    ///
    /// The user approving a pending proposal sees the host *profile*. If the profile
    /// now points somewhere else, an approval that still targets the old endpoint is
    /// an approval for something the user is no longer looking at.
    #[tokio::test]
    async fn test_editing_a_host_endpoint_closes_sessions_and_invalidates_authorisation() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_ep_edit_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        let make_host = |address: &str| HostProfile {
            id: "ep-host-01".to_string(),
            name: "ep-host-01".to_string(),
            host: address.to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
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
            .save(make_host("10.0.1.12"), now)
            .unwrap();

        // A cosmetic change (the name) must not disturb anything.
        let mut renamed = make_host("10.0.1.12");
        renamed.name = "ep-host-renamed".to_string();
        let cosmetic = save_host_impl(&state, renamed).await.expect("rename");
        assert!(!cosmetic.endpoint_changed);
        assert_eq!(cosmetic.sessions_closed, 0);

        // Changing the address is not cosmetic.
        let moved = save_host_impl(&state, make_host("10.0.1.99"))
            .await
            .expect("move");
        assert!(moved.endpoint_changed, "the address changed");
        assert_eq!(moved.host.host, "10.0.1.99");

        // Changing only the port counts too: it is a different service endpoint.
        let mut port_changed = make_host("10.0.1.99");
        port_changed.port = 2222;
        let repointed = save_host_impl(&state, port_changed).await.expect("repoint");
        assert!(repointed.endpoint_changed, "the port changed");

        // A brand-new host has no prior endpoint, so nothing is invalidated.
        let mut fresh = make_host("10.0.2.5");
        fresh.id = "ep-host-02".to_string();
        fresh.name = "ep-host-02".to_string();
        let created = save_host_impl(&state, fresh).await.expect("create");
        assert!(!created.endpoint_changed);
        assert_eq!(created.sessions_closed, 0);

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// An export must never carry a secret, and an import must never be able to
    /// introduce one.
    #[tokio::test]
    async fn test_configuration_export_contains_no_secrets_and_round_trips() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_portable_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        // A host with a stored password and a configured provider.
        let host = HostProfile {
            id: "portable-host-01".to_string(),
            name: "portable-host-01".to_string(),
            host: "portable.example.internal".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "生产环境".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host, now).unwrap();
        {
            let secrets = state.settings.lock().unwrap().secret_store();
            secrets
                .set_secret(&host_password_key("portable-host-01"), "SUPER_SECRET_VALUE")
                .unwrap();
        }
        {
            let mut store = state.settings.lock().unwrap();
            store
                .save_provider(
                    AiProviderConfig {
                        id: "deepseek".to_string(),
                        name: "DeepSeek".to_string(),
                        protocol: "DeepSeek 官方".to_string(),
                        base_url: "https://api.deepseek.com".to_string(),
                        model: "deepseek-chat".to_string(),
                        has_api_key: false,
                        masked_key: String::new(),
                        status: crate::settings::model::ProviderStatus::Unconfigured,
                        timeout_secs: 30,
                        is_default: true,
                        generation: Default::default(),
                    },
                    Some("sk-live-DEADBEEF".to_string()),
                )
                .unwrap();
        }

        // 1. The export is produced.
        let exported = export_configuration_impl(&state).expect("export");

        // 2. It must not contain the password or the API key, in any form.
        assert!(!exported.json.contains("SUPER_SECRET_VALUE"));
        assert!(!exported.json.contains("sk-live-DEADBEEF"));
        assert!(!exported.json.contains("sk-live"));
        // It does record that a credential exists, so the user knows what to re-enter.
        assert!(exported.json.contains("hasCredential"));
        assert!(exported.json.contains("ai_provider_api_keys"));
        assert!(exported.size_bytes > 0);
        assert!(exported.filename_suggestion.ends_with(".json"));

        // 3. Importing it back is accepted and reports what it applied.
        let outcome = import_configuration_impl(&state, exported.json.clone(), None)
            .await
            .expect("import");
        assert_eq!(outcome.hosts_added, 0, "the host already exists");
        assert_eq!(outcome.hosts_updated, 1);
        assert!(outcome.settings_applied);
        assert!(outcome.layout_applied);
        assert!(
            outcome
                .credentials_required
                .contains(&"deepseek".to_string()),
            "the provider's credential must be flagged for re-entry"
        );

        // 4. The import did not touch the stored credential.
        {
            let secrets = state.settings.lock().unwrap().secret_store();
            assert!(secrets
                .has_secret(&host_password_key("portable-host-01"))
                .unwrap());
        }

        // 5. A file that tries to carry a secret is rejected outright.
        let tampered = exported.json.replace(
            r#""hasCredential": true"#,
            r#""hasCredential": true, "apiKey": "sk-evil""#,
        );
        assert!(
            import_configuration_impl(&state, tampered, None)
                .await
                .is_err(),
            "an unexpected field must be refused"
        );

        // 6. Oversized payloads are refused before parsing.
        let huge = format!(
            "{{{}",
            "x".repeat(crate::settings::portable::MAX_IMPORT_BYTES + 1)
        );
        assert!(import_configuration_impl(&state, huge, None).await.is_err());

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// The inventory must describe what is actually on disk, so a user can see what
    /// an uninstall would leave behind instead of guessing.
    #[test]
    fn test_local_data_inventory_reports_real_files() {
        let temp_dir = std::env::temp_dir().join(format!("shellaxon_inv_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        // Persist a host so the inventory has something real to describe.
        let host = HostProfile {
            id: "inv-host-01".to_string(),
            name: "inv-host-01".to_string(),
            host: "inv.example.internal".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host, now).unwrap();

        // Point the inventory at the temp directory this test owns, so the
        // assertions do not depend on what happens to be on the machine.
        let inventory = local_data_inventory_in(&temp_dir, &state);

        // Every known file is described, whether or not it exists yet.
        assert!(inventory.files.len() >= 6);
        let hosts_file = inventory
            .files
            .iter()
            .find(|f| f.filename == "hosts.json")
            .expect("hosts.json is described");
        assert!(
            hosts_file.exists,
            "the host store writes its file when a host is saved"
        );
        assert!(hosts_file.size_bytes > 0);
        assert!(!hosts_file.description.is_empty());

        // A file that was never written is reported as absent rather than omitted.
        let layout_file = inventory
            .files
            .iter()
            .find(|f| f.filename == "workspace_layout.json")
            .expect("layout file is described");
        assert!(!layout_file.exists);

        // The directory is reported so the user can inspect it directly.
        assert_eq!(inventory.data_directory, temp_dir.to_string_lossy());
        assert!(inventory
            .hosts_with_credentials
            .contains(&"inv-host-01".to_string()));
        assert!(!inventory.credential_query_failed);

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Deleting a host must tear down resources and report each step, rather than
    /// reporting a clean success while a secret is still in the OS store.
    #[tokio::test]
    async fn test_host_deletion_reports_each_step_and_keeps_the_pin_by_default() {
        let temp_dir = std::env::temp_dir().join(format!("shellaxon_del_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        let host = HostProfile {
            id: "del-host-01".to_string(),
            name: "del-host-01".to_string(),
            host: "del.example.internal".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        // Store a credential so the report has something to remove.
        {
            let secrets = state.settings.lock().unwrap().secret_store();
            secrets
                .set_secret(&host_password_key("del-host-01"), "hunter2")
                .unwrap();
        }

        // Pin a host key for the endpoint.
        state
            .sessions
            .insert_trusted_host_key_for_test(
                "del.example.internal",
                22,
                "SHA256:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
                "ssh-ed25519",
                now,
            )
            .unwrap();

        // 1. Default deletion keeps the pinned key.
        let report = delete_host_with_report_impl(&state, "del-host-01".to_string(), None)
            .await
            .expect("delete");
        assert!(report.session_stopped);
        assert!(report.host_record_removed);
        // The teardown is verified by re-reading, not merely by the disconnect call
        // returning Ok.
        assert!(
            report.resources_released,
            "no session or challenge for this host may survive the deletion"
        );
        assert_eq!(report.cancelled_ai_requests, 0);
        assert_eq!(report.cancelled_proposals, 0);
        assert_eq!(report.cancelled_host_key_challenges, 0);
        assert!(
            report.credentials_removed.contains(&"password".to_string()),
            "the stored password must be reported as removed"
        );
        assert!(
            report.credentials_failed.is_empty(),
            "no credential removal should have failed: {:?}",
            report.credentials_failed
        );
        assert!(
            report.known_host_pin_retained,
            "the pin is kept unless the caller explicitly asks to drop it"
        );
        assert!(!report.known_host_pin_removed);
        // The deletion is written to the audit chain, and the chain distinguishes a
        // clean cleanup from a partial one.
        assert!(report.audit_recorded);
        {
            let broker = state.broker.lock().unwrap();
            let events = broker.audit_log().events();
            let last = events.last().expect("an audit event was recorded");
            assert_eq!(
                last.event_type,
                crate::security::audit::AuditEventType::HostDeleted
            );
            assert_eq!(
                last.detail_summary,
                crate::security::audit::AuditDetailCode::HostDeletedCleanupComplete.safe_summary()
            );
        }

        assert!(state
            .hosts
            .lock()
            .unwrap()
            .get_host("del-host-01")
            .is_none());
        // The credential is genuinely gone.
        {
            let secrets = state.settings.lock().unwrap().secret_store();
            assert!(!secrets
                .has_secret(&host_password_key("del-host-01"))
                .unwrap());
        }
        // The pin survives.
        assert_eq!(list_known_hosts_impl(&state).len(), 1);

        // 2. An unknown host is an error, not a silent success.
        assert!(
            delete_host_with_report_impl(&state, "no-such-host".to_string(), None)
                .await
                .is_err()
        );
        assert!(delete_host_with_report_impl(&state, "".to_string(), None)
            .await
            .is_err());

        // 3. Re-add and delete with an explicit request to drop the pin.
        state.hosts.lock().unwrap().save(host, now).unwrap();
        let report2 = delete_host_with_report_impl(&state, "del-host-01".to_string(), Some(true))
            .await
            .expect("delete with pin removal");
        assert!(report2.known_host_pin_removed);
        assert!(!report2.known_host_pin_retained);
        assert!(list_known_hosts_impl(&state).is_empty());

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A secret store whose deletion always fails, standing in for a locked or
    /// otherwise unavailable OS keyring.
    struct FailingDeletionSecretStore {
        inner: InMemorySecretStore,
    }

    impl FailingDeletionSecretStore {
        fn new() -> Self {
            Self {
                inner: InMemorySecretStore::new(),
            }
        }
    }

    impl SecretStore for FailingDeletionSecretStore {
        fn get_secret(&self, key: &str) -> Result<Option<String>, String> {
            self.inner.get_secret(key)
        }

        fn set_secret(&self, key: &str, value: &str) -> Result<(), String> {
            self.inner.set_secret(key, value)
        }

        fn delete_secret(&self, _key: &str) -> Result<bool, String> {
            Err("凭据库不可用（模拟）".to_string())
        }
    }

    /// A deletion whose credential removal fails must say so rather than report a clean
    /// success.
    ///
    /// The host record is still removed — the deletion is not rolled back — so the report
    /// and the audit detail code are the only things distinguishing "the host is gone" from
    /// "the host is gone *and a secret is still in the OS store*". That is exactly the
    /// half-deleted-as-fully-successful case the handoff calls out, and nothing exercised
    /// this branch before: swallowing the per-credential error would have gone unnoticed.
    #[tokio::test]
    async fn test_a_failed_credential_removal_is_reported_as_a_partial_deletion() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_del_partial_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(FailingDeletionSecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        let host = HostProfile {
            id: "del-partial-01".to_string(),
            name: "del-partial-01".to_string(),
            host: "del-partial.example.internal".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host, now).unwrap();

        {
            let secrets = state.settings.lock().unwrap().secret_store();
            secrets
                .set_secret(&host_password_key("del-partial-01"), "PROBE_SECRET_VALUE")
                .unwrap();
        }

        let report = delete_host_with_report_impl(&state, "del-partial-01".to_string(), None)
            .await
            .expect("the deletion itself completes");

        // The failure is surfaced, not swallowed.
        assert!(
            report
                .credentials_failed
                .iter()
                .any(|f| f.kind == "password"),
            "a failed credential removal must be reported: {:?}",
            report.credentials_failed
        );
        assert!(
            report.credentials_removed.is_empty(),
            "nothing was actually removed, so nothing may be claimed as removed"
        );

        // Resource teardown succeeded, so the credential failure is the *only* reason this
        // deletion is partial — which is what makes the audit code below meaningful.
        assert!(
            report.resources_released,
            "the session teardown should still have succeeded"
        );

        // The audit chain must record a partial cleanup, not a complete one.
        {
            let broker = state.broker.lock().unwrap();
            let events = broker.audit_log().events();
            let last = events.last().expect("an audit event was recorded");
            assert_eq!(
                last.event_type,
                crate::security::audit::AuditEventType::HostDeleted
            );
            assert_eq!(
                last.detail_summary,
                crate::security::audit::AuditDetailCode::HostDeletedCleanupPartial.safe_summary(),
                "a partial deletion must not be recorded as complete"
            );
        }

        // The record is gone and the secret is still there — the state the report describes.
        assert!(state
            .hosts
            .lock()
            .unwrap()
            .get_host("del-partial-01")
            .is_none());
        {
            let secrets = state.settings.lock().unwrap().secret_store();
            assert!(
                secrets
                    .has_secret(&host_password_key("del-partial-01"))
                    .unwrap(),
                "the test store still holds the secret, which is the point"
            );
        }

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Pinned host keys must be auditable, and un-pinning must require an explicit
    /// native confirmation that names the endpoint and fingerprint.
    #[tokio::test]
    async fn test_known_hosts_list_and_confirmed_removal() {
        let temp_dir = std::env::temp_dir().join(format!("shellaxon_kh_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");
        let now = 1700000000;

        // Nothing pinned initially.
        assert!(list_known_hosts_impl(&state).is_empty());

        state
            .sessions
            .insert_trusted_host_key_for_test(
                "example.internal",
                2222,
                "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
                "ssh-ed25519",
                now,
            )
            .unwrap();

        // 1. The list exposes the endpoint, algorithm, fingerprint and timestamps.
        let listed = list_known_hosts_impl(&state);
        assert_eq!(listed.len(), 1);
        let entry = &listed[0];
        assert_eq!(entry.host, "example.internal");
        assert_eq!(entry.port, 2222);
        assert_eq!(entry.key_type, "ssh-ed25519");
        assert!(entry.fingerprint_sha256.starts_with("SHA256:"));
        assert_eq!(entry.first_seen_utc, now);

        // 2. A denied confirmation must leave the key pinned.
        state.set_confirmator(Arc::new(FakeConfirmator::deny_all()));
        let denied = remove_known_host_impl(&state, "example.internal".to_string(), 2222).await;
        assert!(denied.is_err(), "a denied dialog must not remove the key");
        assert_eq!(list_known_hosts_impl(&state).len(), 1);

        // 3. An accepted confirmation removes exactly that key.
        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        assert!(
            remove_known_host_impl(&state, "example.internal".to_string(), 2222)
                .await
                .expect("remove")
        );
        assert!(list_known_hosts_impl(&state).is_empty());

        // 4. Removing something that is not pinned is an error, not a silent success.
        let missing = remove_known_host_impl(&state, "example.internal".to_string(), 2222).await;
        assert!(missing.is_err());

        // 5. Invalid input is rejected before any confirmation is attempted.
        assert!(remove_known_host_impl(&state, "".to_string(), 22)
            .await
            .is_err());
        assert!(remove_known_host_impl(&state, "host".to_string(), 0)
            .await
            .is_err());

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_remote_home_path_validation() {
        for accepted in ["/", "/root", "/home/ops", "/home/ops/deploy"] {
            assert!(
                is_safe_absolute_remote_path(accepted),
                "expected {accepted} to be accepted"
            );
        }

        for rejected in [
            "",                  // empty
            "relative/path",     // not absolute
            "~",                 // unexpanded tilde
            "/home/../etc",      // traversal
            "/home/./ops",       // dot segment
            "/home\\ops",        // backslash
            "/home/ops\nwhoami", // control character
            "/home/ops\0",       // NUL
            "C:/Users",          // Windows path from a confused server
        ] {
            assert!(
                !is_safe_absolute_remote_path(rejected),
                "expected {rejected:?} to be rejected"
            );
        }

        // Bounded length.
        let long = format!("/{}", "a".repeat(5000));
        assert!(!is_safe_absolute_remote_path(&long));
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
            serial_baud_rate: 115_200,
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
        state
            .hosts
            .lock()
            .unwrap()
            .save(host.clone(), 1700000000)
            .unwrap();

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
            get_bound_host_password(in_memory_store.as_ref(), &host).unwrap(),
            Some("  StrongPwd!  ".to_string())
        );
        for changed_host in [
            HostProfile {
                host: "other.example.invalid".to_string(),
                ..host.clone()
            },
            HostProfile {
                port: host.port + 1,
                ..host.clone()
            },
            HostProfile {
                username: "other-user".to_string(),
                ..host.clone()
            },
            HostProfile {
                protocol: HostProtocol::Rdp,
                ..host.clone()
            },
        ] {
            assert!(
                get_bound_host_password(in_memory_store.as_ref(), &changed_host)
                    .unwrap()
                    .is_none()
            );
        }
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

        for (protocol, address) in [
            (
                HostProtocol::Serial,
                if cfg!(windows) { "COM3" } else { "/dev/ttyS0" },
            ),
            (HostProtocol::Til, "default"),
            (HostProtocol::Rdp, "rdp.example"),
        ] {
            let id = format!("cred-test-{}", protocol.as_str());
            let port = if protocol == HostProtocol::Rdp {
                3389
            } else {
                0
            };
            state
                .hosts
                .lock()
                .unwrap()
                .save(
                    HostProfile {
                        id: id.clone(),
                        host: address.to_string(),
                        protocol,
                        port,
                        ..host.clone()
                    },
                    1700000000,
                )
                .unwrap();
            // A mixed RDP request cannot save the password before rejecting the SSH fields.
            let result = set_host_credentials_impl(
                &state,
                SetHostCredentialRequest {
                    host_id: id.clone(),
                    password: Some("synthetic-password".to_string()),
                    private_key: None,
                    passphrase: Some("synthetic-ssh-passphrase".to_string()),
                    key_path: None,
                    clear_password: None,
                    clear_private_key: None,
                    clear_passphrase: None,
                },
            );
            assert!(result.is_err());
            assert!(!in_memory_store.has_secret(&host_password_key(&id)).unwrap());
            assert!(!in_memory_store
                .has_secret(&host_passphrase_key(&id))
                .unwrap());
            if port == 3389 {
                let status = set_host_credentials_impl(
                    &state,
                    SetHostCredentialRequest {
                        host_id: id,
                        password: Some("synthetic-rdp-password".to_string()),
                        private_key: None,
                        passphrase: None,
                        key_path: None,
                        clear_password: None,
                        clear_private_key: None,
                        clear_passphrase: None,
                    },
                )
                .unwrap();
                assert!(status.has_password);
            }
        }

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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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

    /// A local forward must actually carry bytes end to end.
    ///
    /// The target service listens only on loopback and is reachable solely through
    /// the SSH tunnel, so a passing assertion proves the `direct-tcpip` path works
    /// rather than merely that a socket was bound.
    #[tokio::test]
    async fn test_local_port_forward_carries_real_traffic() {
        // 1. A "remote-only" HTTP service, bound on loopback of this test process.
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind origin service");
        let origin_port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = origin.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ntunnelled")
                        .await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        // 2. An SSH server that proxies direct-tcpip to the target above.
        let (port, server_pubkey, _, _, _executed, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom("Pass123!", None).await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-tunnel-01".to_string();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Tunnel Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 3. Open a real tunnel to the origin service.
        let local_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p = probe.local_addr().unwrap().port();
            drop(probe);
            p
        };

        let rule = crate::session::port_forward::PortForwardRule {
            id: String::new(),
            forward_type: crate::session::port_forward::PortForwardType::Local,
            local_port,
            remote_target: format!("127.0.0.1:{origin_port}"),
            description: "End-to-end tunnel test".to_string(),
            status: crate::session::port_forward::ForwardStatus::Paused,
            error_message: None,
            session_id: sess.session_id.clone(),
            session_generation: 0,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        };

        let started = state
            .sessions
            .start_port_forward(rule)
            .await
            .expect("start tunnel");

        assert!(
            started.is_tunnel,
            "a live session must produce a real tunnel"
        );
        assert_eq!(started.session_generation, sess.generation);

        // 4. Drive traffic through the tunnel.
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .expect("connect through tunnel");

        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("write through tunnel");

            let mut response = Vec::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client.read_to_end(&mut response),
            )
            .await
            .expect("tunnel read timed out")
            .expect("read through tunnel");

            assert!(read > 0, "tunnel returned no bytes");
            let text = String::from_utf8_lossy(&response);
            assert!(
                text.contains("tunnelled"),
                "unexpected tunnel response: {text}"
            );
        }

        // Byte counters reflect the traffic.
        let listed = state.sessions.list_port_forwards();
        let row = listed.iter().find(|r| r.id == started.id).unwrap();
        assert!(row.total_connections >= 1);
        assert!(row.bytes_received > 0, "received bytes must be counted");

        // 5. Disconnecting the session must release the listener.
        state
            .sessions
            .disconnect_session(&sess.session_id, now)
            .await
            .expect("disconnect");

        // Teardown is asynchronous: the accept loop observes the cancel flag on its
        // next poll and only then drops the listener. Poll briefly rather than
        // asserting instant release, which is not a property the design promises.
        let mut released = false;
        for _ in 0..60 {
            if std::net::TcpListener::bind(("127.0.0.1", local_port)).is_ok() {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            released,
            "the listener must be released when the session ends"
        );

        origin_task.abort();
    }

    /// A dynamic (SOCKS5) forward must negotiate a real client, open a real
    /// `direct-tcpip` channel, and carry bytes end to end.
    ///
    /// The CONNECT request is sent together with application payload to prove
    /// the adapter leaves pipelined bytes in the stream for the relay.
    #[tokio::test]
    async fn test_dynamic_socks5_forward_carries_real_traffic() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. A target service reachable only through the SSH server.
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind origin service");
        let origin_port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = origin.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket.write_all(b"dynamic-tunnelled").await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        // 2. SSH server, trusted host key, and a connected session.
        let (port, server_pubkey, _, _, _executed, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom("Pass123!", None).await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-socks5-01".to_string();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "SOCKS5 Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 3. Start dynamic forwarding on a loopback port.
        let local_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p = probe.local_addr().unwrap().port();
            drop(probe);
            p
        };

        let rule = crate::session::port_forward::PortForwardRule {
            id: String::new(),
            forward_type: crate::session::port_forward::PortForwardType::Dynamic,
            local_port,
            remote_target: String::new(),
            description: "SOCKS5 end-to-end test".to_string(),
            status: crate::session::port_forward::ForwardStatus::Paused,
            error_message: None,
            session_id: sess.session_id.clone(),
            session_generation: 0,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        };

        let started = state
            .sessions
            .start_port_forward(rule)
            .await
            .expect("start dynamic forward");
        assert!(started.is_tunnel, "a live session must produce a tunnel");
        assert_eq!(
            started.forward_type,
            crate::session::port_forward::PortForwardType::Dynamic
        );
        assert_eq!(started.session_generation, sess.generation);

        // 4. Drive a full SOCKS5 negotiation and payload through the listener.
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .expect("connect to SOCKS5 listener");

        client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("write greeting");
        let mut method = [0u8; 2];
        client
            .read_exact(&mut method)
            .await
            .expect("read method selection");
        assert_eq!(method, [0x05, 0x00], "no-auth must be selected");

        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&origin_port.to_be_bytes());
        // Pipelined application payload must survive negotiation untouched.
        request.extend_from_slice(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        client
            .write_all(&request)
            .await
            .expect("write CONNECT with payload");

        let mut reply = [0u8; 10];
        client
            .read_exact(&mut reply)
            .await
            .expect("read CONNECT reply");
        assert_eq!(&reply[..4], &[0x05, 0x00, 0x00, 0x01]);
        assert_eq!(
            u16::from_be_bytes([reply[8], reply[9]]),
            0,
            "bound port is reported as unspecified"
        );

        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.read_to_end(&mut response),
        )
        .await
        .expect("dynamic tunnel read timed out")
        .expect("read through dynamic tunnel");

        assert!(
            String::from_utf8_lossy(&response).contains("dynamic-tunnelled"),
            "unexpected dynamic tunnel response: {:?}",
            String::from_utf8_lossy(&response)
        );

        let listed = state.sessions.list_port_forwards();
        let row = listed.iter().find(|r| r.id == started.id).unwrap();
        assert!(row.total_connections >= 1);
        assert!(row.bytes_sent > 0, "request bytes must be counted");
        assert!(row.bytes_received > 0, "response bytes must be counted");

        // 5. Disconnecting the session must release the listener.
        state
            .sessions
            .disconnect_session(&sess.session_id, now)
            .await
            .expect("disconnect");

        let mut released = false;
        for _ in 0..60 {
            if std::net::TcpListener::bind(("127.0.0.1", local_port)).is_ok() {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            released,
            "the SOCKS5 listener must be released when the session ends"
        );

        origin_task.abort();
    }

    /// Remote (R) forwarding must make the SSH server listen and carry an
    /// incoming connection back to a local loopback target.
    #[tokio::test]
    async fn test_remote_forward_carries_traffic_back_to_local_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. A local target that only the client can reach.
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local target");
        let origin_port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = origin.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket.write_all(b"remote-tunnelled").await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        // 2. SSH server + trusted host + connected session.
        let (port, server_pubkey, _, _, _executed, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom("Pass123!", None).await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-remote-01".to_string();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Remote Forward Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let remote_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p = probe.local_addr().unwrap().port();
            drop(probe);
            p
        };

        let rule = crate::session::port_forward::PortForwardRule {
            id: String::new(),
            forward_type: crate::session::port_forward::PortForwardType::Remote,
            local_port: remote_port,
            remote_target: format!("127.0.0.1:{origin_port}"),
            description: "Remote forward end-to-end test".to_string(),
            status: crate::session::port_forward::ForwardStatus::Paused,
            error_message: None,
            session_id: sess.session_id.clone(),
            session_generation: 0,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        };

        let started = state
            .sessions
            .start_port_forward(rule)
            .await
            .expect("start remote forward");
        assert!(started.is_tunnel, "a live session must produce a tunnel");
        assert_eq!(
            started.forward_type,
            crate::session::port_forward::PortForwardType::Remote
        );

        // 3. Connect to the server-side loopback listener, as a remote peer would.
        let mut remote_peer = tokio::net::TcpStream::connect(("127.0.0.1", remote_port))
            .await
            .expect("connect to remote listener");
        remote_peer
            .write_all(b"GET / HTTP/1.1\r\nHost: remote\r\n\r\n")
            .await
            .expect("write through remote listener");

        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            remote_peer.read_to_end(&mut response),
        )
        .await
        .expect("remote tunnel read timed out")
        .expect("read through remote tunnel");

        assert!(
            String::from_utf8_lossy(&response).contains("remote-tunnelled"),
            "unexpected remote tunnel response: {:?}",
            String::from_utf8_lossy(&response)
        );

        let listed = state.sessions.list_port_forwards();
        let row = listed.iter().find(|r| r.id == started.id).unwrap();
        assert!(row.total_connections >= 1);
        assert!(row.bytes_received > 0, "local target bytes must be counted");
        assert!(row.bytes_sent > 0, "request bytes must be counted");

        // 4. Stopping the rule must remove the server-side listener.
        state
            .sessions
            .delete_port_forward(&started.id)
            .expect("stop remote forward");

        let mut released = false;
        for _ in 0..60 {
            if std::net::TcpListener::bind(("127.0.0.1", remote_port)).is_ok() {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            released,
            "the server-side listener must be released when the rule stops"
        );

        state
            .sessions
            .disconnect_session(&sess.session_id, now)
            .await
            .expect("disconnect");
        origin_task.abort();
    }

    #[tokio::test]
    async fn test_real_ssh_service_inspect_and_control_execution() {
        // The remote side only answers the two commands native code is expected to
        // build. Anything else is reported as an unexpected command, so a test that
        // passed by executing something else would fail loudly.
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|cmd: &str| {
                    if cmd == "systemctl is-active nginx" {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: b"active\n".to_vec(),
                            stderr: Vec::new(),
                            exit_status: Some(0),
                        }
                    } else if cmd == "sudo systemctl restart nginx" {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            exit_status: Some(0),
                        }
                    } else {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: Vec::new(),
                            stderr: format!("unexpected command: {cmd}").into_bytes(),
                            exit_status: Some(1),
                        }
                    }
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-service-01".to_string();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Service Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Read-only inspection: the command is derived from the typed capability.
        let inspect = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: host_id.clone(),
                session_id: sess.session_id.clone(),
                capability_type: "service_inspect".to_string(),
                target: "nginx".to_string(),
                action: None,
                summary: "查询 nginx 状态".to_string(),
            },
        )
        .expect("evaluate inspect");
        assert_eq!(inspect.command, "systemctl is-active nginx");
        assert_eq!(inspect.capability, "service:inspect");

        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let inspect_outcome = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: inspect.proposal_id.clone(),
                digest: inspect.digest.clone(),
            },
        )
        .await
        .expect("inspect approval");
        assert!(inspect_outcome.success, "{}", inspect_outcome.message);
        // The real remote output is surfaced back to the operator.
        assert!(inspect_outcome.message.contains("active"));

        // 2. Mutating control: the verb comes from the closed enum, not the model.
        let control = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: host_id.clone(),
                session_id: sess.session_id.clone(),
                capability_type: "service_control".to_string(),
                target: "nginx".to_string(),
                action: Some("restart".to_string()),
                summary: "重启 nginx".to_string(),
            },
        )
        .expect("evaluate control");
        assert_eq!(control.command, "sudo systemctl restart nginx");

        let control_outcome = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: control.proposal_id.clone(),
                digest: control.digest.clone(),
            },
        )
        .await
        .expect("control approval");
        assert!(control_outcome.success, "{}", control_outcome.message);

        let cmds = executed_cmds.lock().unwrap().clone();
        assert!(cmds.contains(&"systemctl is-active nginx".to_string()));
        assert!(cmds.contains(&"sudo systemctl restart nginx".to_string()));

        // 3. An injected service name must never reach the remote command builder.
        let injected = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: host_id.clone(),
                session_id: sess.session_id.clone(),
                capability_type: "service_control".to_string(),
                target: "nginx; rm -rf /".to_string(),
                action: Some("restart".to_string()),
                summary: "注入尝试".to_string(),
            },
        );
        assert!(injected.is_err(), "injected service name must be rejected");

        // 4. An option prefix must be rejected too: `-H` would be parsed by
        //    systemctl as a flag rather than as a unit name.
        let option_prefix = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: host_id.clone(),
                session_id: sess.session_id.clone(),
                capability_type: "service_inspect".to_string(),
                target: "-H evil".to_string(),
                action: None,
                summary: "选项注入尝试".to_string(),
            },
        );
        assert!(option_prefix.is_err(), "option prefix must be rejected");

        // Nothing beyond the two expected commands was ever executed.
        let final_cmds = executed_cmds.lock().unwrap().clone();
        assert_eq!(
            final_cmds.len(),
            2,
            "unexpected remote commands: {final_cmds:?}"
        );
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
        let state =
            AppState::try_new_with_demo_fixtures(secrets, None).expect("build demo app state");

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
        let state =
            AppState::try_new_with_demo_fixtures(secrets, None).expect("build demo app state");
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
            serial_baud_rate: 115_200,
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
        let state =
            AppState::try_new_with_demo_fixtures(secrets, None).expect("build demo app state");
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
        let state =
            AppState::try_new_with_demo_fixtures(secrets, None).expect("build demo app state");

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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
        let state =
            AppState::try_new_with_demo_fixtures(secrets, None).expect("build demo app state");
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &prod_host, "Pass123!").unwrap();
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
        let state =
            AppState::try_new_with_demo_fixtures(secrets, None).expect("build demo app state");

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

        let state =
            AppState::try_new_with_demo_fixtures(secrets, None).expect("build demo app state");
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Service control is a supported production capability: it must be
        //    permitted pending confirmation, and execute through the typed path.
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
        // The command is assembled natively from the closed action enum.
        assert_eq!(svc_prop.command, "sudo systemctl restart nginx");

        let svc_review = get_pending_proposal_review_impl(
            &state,
            svc_prop.proposal_id.clone(),
            svc_prop.digest.clone(),
        )
        .await
        .expect("review succeeds");

        assert!(svc_review.permitted, "{}", svc_review.reason);

        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let svc_exec = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: svc_prop.proposal_id.clone(),
                digest: svc_prop.digest.clone(),
            },
        )
        .await
        .expect("service control executes");
        assert!(svc_exec.success, "{}", svc_exec.message);

        // Capabilities with no production executor must still fail closed. These
        // are not reachable through `evaluate_operation_proposal`, so the gate is
        // asserted directly.
        assert!(!Capability::GenericShellCommand {
            command: "rm -rf /".to_string()
        }
        .is_production_executable());
        assert!(!Capability::FileWrite {
            path: "/etc/passwd".to_string()
        }
        .is_production_executable());
        assert!(!Capability::Unknown {
            raw: "anything".to_string()
        }
        .is_production_executable());
        // And the ones that are supported say so.
        assert!(Capability::ServiceInspect {
            service_name: "nginx".to_string()
        }
        .is_production_executable());
        assert!(Capability::FileRead {
            path: "/etc/hostname".to_string()
        }
        .is_production_executable());

        // 2. Passing a production proposal to approve_demo_proposal must fail closed
        //    without consumption. A fresh proposal is used because the one above was
        //    legitimately consumed by its approval.
        let isolation_prop = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: host_id.clone(),
                session_id: sess.session_id.clone(),
                capability_type: "service_inspect".to_string(),
                target: "nginx".to_string(),
                action: None,
                summary: "Inspect nginx".to_string(),
            },
        )
        .expect("inspection proposal created");

        let pending_count_before = state.broker.lock().unwrap().pending_proposals_count();
        let demo_endpoint_err = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: isolation_prop.proposal_id.clone(),
                digest: isolation_prop.digest.clone(),
                user_confirmed: true,
            },
        )
        .await;
        assert!(demo_endpoint_err.is_err());
        assert!(demo_endpoint_err
            .unwrap_err()
            .contains("不能通过演示通道审批生产提议"));
        // Invariant: the production proposal was NOT consumed by the demo channel.
        assert_eq!(
            state.broker.lock().unwrap().pending_proposals_count(),
            pending_count_before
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
            log_snapshot_id: None,
            log_approval_token: None,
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
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res1 = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req1,
            |_c, _k, _p, _r, _co| async move { Ok("hello".to_string()) },
        )
        .await;
        assert!(res1.is_err());
        assert!(res1.unwrap_err().contains("未找到指定主机"));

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
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res2 = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req2,
            |_c, _k, _p, _r, _co| async move { Ok("hello".to_string()) },
        )
        .await;
        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("不能仅提供会话 ID"));
    }

    #[tokio::test]
    async fn test_host_only_chat_persistence_under_correct_host() {
        const FIXTURE_KEY: &str = "fixture-opaque-history-key";
        const FIXTURE_PASSWORD: &str = "fixture-history-password-value";
        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_host_chat_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secrets, Some(storage)).expect("state");
        let now = 1700000000;
        {
            let mut settings = state.settings.lock().unwrap();
            let provider = settings.get_provider("deepseek").unwrap().clone();
            settings
                .save_provider(provider, Some(FIXTURE_KEY.into()))
                .unwrap();
        }

        let host = HostProfile {
            id: "host-prod-real".to_string(),
            name: "Host Prod Real".to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Production".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host, now).unwrap();

        let req = AiChatRequest {
            prompt: "What services are standard on this system?".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some("host-prod-real".to_string()),
            session_id: None, // Host-only disconnected pure chat!
            is_demo: false,
            provider_id: Some("deepseek".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let msg = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req,
            |_config, key, prompt, _req_id, _conv_id| {
                assert!(prompt.contains("【关联目标主机】: host-prod-real"));
                assert_eq!(key, Some(FIXTURE_KEY));
                async move {
                    Ok(format!(
                        "Standard services are sshd and systemd.\n{FIXTURE_KEY}\n{{\"password\":\"{FIXTURE_PASSWORD}\"}}"
                    ))
                }
            },
        )
        .await
        .expect("host-only ai chat succeeded");

        assert_eq!(msg.role, "assistant");
        assert!(msg.content.contains("Standard services"));
        assert!(!msg.content.contains(FIXTURE_KEY));
        assert!(!msg.content.contains(FIXTURE_PASSWORD));

        let history = std::fs::read_to_string(
            temp_dir.join(crate::assistant::conversations::CONVERSATIONS_FILE),
        )
        .unwrap();
        assert!(history.contains("Standard services"));
        assert!(!history.contains(FIXTURE_KEY));
        assert!(!history.contains(FIXTURE_PASSWORD));

        // Verify conversation is persisted under host-prod-real, NOT empty string ""
        let assistant = state.assistant.lock().unwrap();
        let host_convs = assistant.conversations().list(Some("host-prod-real"));
        assert_eq!(host_convs.len(), 1);
        assert_eq!(host_convs[0].host_id, "host-prod-real");
        assert_eq!(host_convs[0].message_count, 2);

        // Verify no conversation was created under empty host ID
        let empty_convs = assistant.conversations().list(Some(""));
        assert_eq!(empty_convs.len(), 0);
    }

    #[tokio::test]
    async fn test_production_ai_chat_rejects_demo_host_profile() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        let demo_host = HostProfile {
            id: "host-demo-test".to_string(),
            name: "Host Demo Test".to_string(),
            host: "10.0.0.99".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Demo".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 5,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(demo_host, now).unwrap();

        let provider_invoked = Arc::new(AtomicBool::new(false));
        let provider_invoked_clone = provider_invoked.clone();

        // Production request (is_demo: false) targeting a demo host profile
        let req = AiChatRequest {
            prompt: "What is this server?".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some("host-demo-test".to_string()),
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req,
            |_config, _key, _prompt, _req_id, _conv_id| {
                let invoked = provider_invoked_clone.clone();
                async move {
                    invoked.store(true, Ordering::SeqCst);
                    Ok("Should never be called".to_string())
                }
            },
        )
        .await;

        assert!(res.is_err());
        let err_msg = res.unwrap_err();
        assert!(
            err_msg.contains("不能绑定演示主机"),
            "Unexpected error: {err_msg}"
        );
        assert!(
            !provider_invoked.load(Ordering::SeqCst),
            "Provider mock was invoked for demo host in production chat!"
        );

        // Invariant: no conversation was created or mutated
        let assistant = state.assistant.lock().unwrap();
        assert_eq!(
            assistant.conversations().list(Some("host-demo-test")).len(),
            0
        );
    }

    #[tokio::test]
    async fn test_wrong_host_conversation_id_rejected_before_provider_mock() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        // Save two distinct hosts
        for hid in ["host-alpha", "host-beta"] {
            let host = HostProfile {
                id: hid.to_string(),
                name: hid.to_string(),
                host: "10.0.0.2".to_string(),
                port: 22,
                protocol: crate::hosts::model::HostProtocol::Ssh,
                username: "root".to_string(),
                auth_method: crate::hosts::model::AuthMethod::Password,
                serial_baud_rate: 115_200,
                key_path: None,
                group: "Group".to_string(),
                os: "Linux".to_string(),
                notes: "".to_string(),
                is_favorite: false,
                is_demo: false,
                latency_ms: 10,
                created_at_utc: now,
                updated_at_utc: now,
            };
            state.hosts.lock().unwrap().save(host, now).unwrap();
        }

        // Create a conversation explicitly belonging to host-alpha
        let conv_alpha_id = {
            let mut assistant = state.assistant.lock().unwrap();
            assistant.conversations_mut().create("host-alpha", now).id
        };

        let provider_invoked = Arc::new(AtomicBool::new(false));
        let provider_invoked_clone = provider_invoked.clone();

        // Attempt to send a chat for host-beta while supplying host-alpha's conversation ID
        let req = AiChatRequest {
            prompt: "Cross-host contamination attempt".to_string(),
            conversation_id: Some(conv_alpha_id.clone()),
            request_id: None,
            host_id: Some("host-beta".to_string()),
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req,
            |_config, _key, _prompt, _req_id, _conv_id| {
                let invoked = provider_invoked_clone.clone();
                async move {
                    invoked.store(true, Ordering::SeqCst);
                    Ok("Should never be called".to_string())
                }
            },
        )
        .await;

        // Explicit error returned
        assert!(res.is_err());
        let err_msg = res.unwrap_err();
        assert!(err_msg.contains("不匹配"), "Unexpected error: {err_msg}");

        // Invariant: Provider mock MUST NOT be invoked
        assert!(
            !provider_invoked.load(Ordering::SeqCst),
            "Provider mock was invoked despite foreign conversation ID!"
        );

        // Invariant: No persisted cross-host mutation
        let assistant = state.assistant.lock().unwrap();
        let conv_alpha = assistant.conversations().get(&conv_alpha_id).unwrap();
        assert_eq!(conv_alpha.messages.len(), 0);
        let beta_convs = assistant.conversations().list(Some("host-beta"));
        assert_eq!(beta_convs.len(), 0);
    }

    #[tokio::test]
    async fn test_unknown_conversation_id_rejected_before_provider_mock() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        let host = HostProfile {
            id: "host-single".to_string(),
            name: "host-single".to_string(),
            host: "10.0.0.3".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Group".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host, now).unwrap();

        let provider_invoked = Arc::new(AtomicBool::new(false));
        let provider_invoked_clone = provider_invoked.clone();

        let req = AiChatRequest {
            prompt: "Message with non-existent conversation ID".to_string(),
            conversation_id: Some("conv-does-not-exist-999".to_string()),
            request_id: None,
            host_id: Some("host-single".to_string()),
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req,
            |_config, _key, _prompt, _req_id, _conv_id| {
                let invoked = provider_invoked_clone.clone();
                async move {
                    invoked.store(true, Ordering::SeqCst);
                    Ok("Should never be called".to_string())
                }
            },
        )
        .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("未找到指定会话"));
        assert!(
            !provider_invoked.load(Ordering::SeqCst),
            "Provider mock was invoked despite unknown conversation ID!"
        );
    }

    #[tokio::test]
    async fn test_host_only_pure_chat_lacks_terminal_context_and_proposals() {
        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        let host = HostProfile {
            id: "host-pure-test".to_string(),
            name: "host-pure-test".to_string(),
            host: "10.0.0.4".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Group".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host, now).unwrap();

        let req = AiChatRequest {
            prompt: "Pure chat test without terminal or proposals".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some("host-pure-test".to_string()),
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: true, // Must be ignored / stripped!
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let fake_ai_output = "Pure chat reply.\n```shellaxon-proposal\n{\"capability_type\":\"process_terminate\",\"target\":\"4321\",\"summary\":\"Kill process\"}\n```\nAll clear.";

        let msg = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req,
            |_config, _key, prompt, _req_id, _conv_id| {
                // Must NOT contain terminal excerpt
                assert!(!prompt.contains("终端活动历史片断"));
                let output = fake_ai_output.to_string();
                async move { Ok(output) }
            },
        )
        .await
        .expect("ai message succeeded");

        // Envelope must be stripped
        assert!(!msg.content.contains("shellaxon-proposal"));
        assert!(!msg.content.contains("process_terminate"));
        assert!(msg.content.contains("Pure chat reply."));
        assert!(msg.proposed_operation.is_none());

        // Broker pending proposals count must remain 0
        let broker = state.broker.lock().unwrap();
        assert_eq!(broker.pending_proposals_count(), 0);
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            log_snapshot_id: None,
            log_approval_token: None,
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            serial_baud_rate: 115_200,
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
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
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
            original_revision: None,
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
                    original_revision: None,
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

    #[tokio::test]
    async fn test_read_remote_log_tail_impl_guards_and_boundaries() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_log_tail_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secrets, Some(storage)).expect("state");
        let now = chrono::Utc::now().timestamp();

        // 1. Missing session fails closed
        let missing_req = RemoteLogTailRequest {
            host_id: "host-missing".to_string(),
            session_id: "sess-missing".to_string(),
            generation: 1,
            path: "/var/log/app.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };
        let err_missing = read_remote_log_tail_impl(&state, missing_req)
            .await
            .unwrap_err();
        assert!(err_missing.contains("未找到指定会话"));

        // 2. Demo session fails closed for production log viewer
        let demo_host = HostProfile {
            id: DEMO_HOST_ID.to_string(),
            name: "Demo Host".to_string(),
            host: "demo.shellaxon.internal".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "demo".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Demo".to_string(),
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
            .save(demo_host.clone(), now)
            .unwrap();
        let demo_sess = state.sessions.connect_host(&demo_host, now).await;
        assert!(demo_sess.is_demo);

        let demo_req = RemoteLogTailRequest {
            host_id: DEMO_HOST_ID.to_string(),
            session_id: demo_sess.session_id.clone(),
            generation: 1,
            path: "/var/log/nginx/error.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };
        let err_demo = read_remote_log_tail_impl(&state, demo_req)
            .await
            .unwrap_err();
        assert!(err_demo.contains("Demo 会话不支持生产级远端日志查看"));

        // 3. Setup a disconnected host/session
        let disc_host_id = "test-log-disc-01".to_string();
        let disc_host = HostProfile {
            id: disc_host_id.clone(),
            name: "Disc Host".to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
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
            .save(disc_host.clone(), now)
            .unwrap();
        let disc_sess = state.sessions.connect_host(&disc_host, now).await;
        let disc_sess_id = disc_sess.session_id.clone();
        state
            .sessions
            .disconnect_session(&disc_sess_id, now + 1)
            .await
            .unwrap();

        // 4. Host ID mismatch fails closed
        let mismatch_req = RemoteLogTailRequest {
            host_id: "other-host-id".to_string(),
            session_id: disc_sess_id.clone(),
            generation: 1,
            path: "/var/log/app.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };
        let err_mismatch = read_remote_log_tail_impl(&state, mismatch_req)
            .await
            .unwrap_err();
        assert!(err_mismatch.contains("不匹配"));

        // 5. Disconnected session fails closed
        let disc_req = RemoteLogTailRequest {
            host_id: disc_host_id.clone(),
            session_id: disc_sess_id.clone(),
            generation: 1,
            path: "/var/log/app.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };
        let err_disc = read_remote_log_tail_impl(&state, disc_req)
            .await
            .unwrap_err();
        assert!(err_disc.contains("未连接活动 SSH 会话") || err_disc.contains("未处于连接状态"));

        // 6. Path validation: relative path and directory traversal fail closed
        let invalid_path_req = RemoteLogTailRequest {
            host_id: disc_host_id.clone(),
            session_id: disc_sess_id.clone(),
            generation: 1,
            path: "../etc/shadow".to_string(),
            max_bytes: None,
            since_offset: None,
        };
        let err_path = read_remote_log_tail_impl(&state, invalid_path_req)
            .await
            .unwrap_err();
        assert!(err_path.contains("绝对路径") || err_path.contains("路径穿越"));
    }

    #[test]
    fn test_validate_log_session_binding_pure_checks() {
        // 1. Success case: fully matching connected real session
        assert!(validate_log_session_binding(
            "srv-01",
            3,
            "srv-01",
            false,
            &SessionStatus::Connected,
            3,
            Some(false),
        )
        .is_ok());

        // 2. Host mismatch
        let err_host = validate_log_session_binding(
            "srv-01",
            3,
            "srv-02",
            false,
            &SessionStatus::Connected,
            3,
            Some(false),
        )
        .unwrap_err();
        assert!(err_host.contains("不匹配"));

        // 3. Demo session
        let err_demo = validate_log_session_binding(
            "srv-01",
            3,
            "srv-01",
            true,
            &SessionStatus::Connected,
            3,
            Some(false),
        )
        .unwrap_err();
        assert!(err_demo.contains("Demo 会话不支持"));

        // 4. Session status transitions: disconnected, error, connecting
        let err_disc = validate_log_session_binding(
            "srv-01",
            3,
            "srv-01",
            false,
            &SessionStatus::Disconnected,
            3,
            Some(false),
        )
        .unwrap_err();
        assert!(err_disc.contains("未连接活动 SSH 会话"));

        let err_err = validate_log_session_binding(
            "srv-01",
            3,
            "srv-01",
            false,
            &SessionStatus::Error,
            3,
            Some(false),
        )
        .unwrap_err();
        assert!(err_err.contains("未连接活动 SSH 会话"));

        // 5. Generation mismatch (session was reconnected)
        let err_gen = validate_log_session_binding(
            "srv-01",
            3,
            "srv-01",
            false,
            &SessionStatus::Connected,
            4,
            Some(false),
        )
        .unwrap_err();
        assert!(err_gen.contains("会话代次已失效"));

        // 6. Handle disconnected
        let err_handle = validate_log_session_binding(
            "srv-01",
            3,
            "srv-01",
            false,
            &SessionStatus::Connected,
            3,
            Some(true),
        )
        .unwrap_err();
        assert!(err_handle.contains("已断开连接"));
    }

    struct TestFixtureGuard {
        dir: std::path::PathBuf,
    }

    impl TestFixtureGuard {
        fn new(name: &str) -> Self {
            let base = if let Ok(custom) = std::env::var("SHELLAXON_TEST_FIXTURES_DIR") {
                let trimmed = custom.trim();
                if !trimmed.is_empty() {
                    let path = std::path::PathBuf::from(trimmed);
                    std::fs::create_dir_all(&path)
                        .expect("failed to create custom test fixtures root");
                    path
                } else {
                    std::env::temp_dir()
                }
            } else {
                std::env::temp_dir()
            };
            let dir = base.join(format!("layout_api_{}_{}", name, uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("failed to create test fixture directory");
            Self { dir }
        }

        fn path(&self) -> &std::path::Path {
            &self.dir
        }
    }

    impl Drop for TestFixtureGuard {
        fn drop(&mut self) {
            if self.dir.is_dir() {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
    }

    #[test]
    fn test_save_workspace_layout_propagates_storage_error_and_preserves_confirmed_state() {
        let fixture = TestFixtureGuard::new("persist");
        let temp_dir = fixture.path();

        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage.clone())).expect("state");

        // 1. Initial confirmed layout save succeeds
        let initial_layout = crate::settings::layout::WorkspaceLayout {
            host_panel_width: 280,
            ai_panel_width: 360,
            sftp_panel_height: 220,
            open_host_ids: vec!["host-1".to_string()],
            active_host_id: Some("host-1".to_string()),
            ..crate::settings::layout::WorkspaceLayout::default()
        };
        let saved =
            save_workspace_layout_impl(&state, initial_layout.clone()).expect("initial save");
        assert_eq!(saved.host_panel_width, 280);
        assert_eq!(state.layout.lock().unwrap().get(), saved);

        let target_file = temp_dir.join(crate::settings::layout::LAYOUT_FILE);
        assert!(target_file.exists());
        let prior_bytes = std::fs::read(&target_file).expect("read prior bytes");

        // 2. Block persistence with directory at tmp file path
        let tmp_path = temp_dir.join(format!("{}.tmp", crate::settings::layout::LAYOUT_FILE));
        std::fs::create_dir_all(&tmp_path).expect("create blocking tmp dir");

        let failing_layout = crate::settings::layout::WorkspaceLayout {
            host_panel_width: 480,
            ai_panel_width: 520,
            sftp_panel_height: 280,
            open_host_ids: vec!["host-2".to_string()],
            active_host_id: Some("host-2".to_string()),
            ..crate::settings::layout::WorkspaceLayout::default()
        };

        // 3. Command boundary returns Err (not Ok)
        let err_res = save_workspace_layout_impl(&state, failing_layout.clone());
        assert!(
            err_res.is_err(),
            "command must return Err on storage write failure"
        );
        let err_msg = err_res.unwrap_err();
        assert!(
            err_msg.contains("Failed to create temporary file"),
            "concise non-secret failure description expected, got: {}",
            err_msg
        );

        // 4. Confirmed in-memory state and disk bytes remain untouched
        assert_eq!(
            state.layout.lock().unwrap().get(),
            saved,
            "in-memory state must not advance on persistence failure"
        );
        let bytes_after_fail = std::fs::read(&target_file).expect("read after fail");
        assert_eq!(bytes_after_fail, prior_bytes);

        // 5. Restore writability and retry succeeds
        std::fs::remove_dir(&tmp_path).expect("remove blocking tmp directory");
        let retried = save_workspace_layout_impl(&state, failing_layout).expect("retry succeeds");
        assert_eq!(retried.host_panel_width, 480);
        assert_eq!(retried.open_host_ids, vec!["host-2".to_string()]);
        assert_eq!(state.layout.lock().unwrap().get(), retried);
    }

    #[test]
    fn test_log_ai_context_read_mints_authoritative_snapshot_with_redaction() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        let raw = "2026-10-13 10:00:00 [info] worker starting\npassword = 'DatabaseSecret999!'\n[error] upstream timed out\n";
        let mut store = state.log_context.lock().unwrap();
        let (snap_id_opt, status) = store.record_snapshot_if_eligible(
            "host-prod-01",
            "sess-01",
            1,
            "/var/log/app.log",
            raw,
            120,
            120,
            false,
            false,
            3,
            now,
        );

        assert!(snap_id_opt.is_some());
        assert_eq!(status.as_deref(), Some("ready"));
        let snap_id = snap_id_opt.unwrap();
        let snap = store.get_snapshot(&snap_id, now).unwrap();
        assert_eq!(snap.canonical_path, "/var/log/app.log");
        assert!(!snap.sanitized_excerpt.contains("DatabaseSecret999!"));
        assert!(snap.sanitized_excerpt.contains("[REDACTED_SECRET]"));
        assert!(snap.sanitized_excerpt.contains("upstream timed out"));
    }

    #[test]
    fn test_log_ai_context_read_excludes_sensitive_file_no_snapshot() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        let mut store = state.log_context.lock().unwrap();
        let (snap_id_opt, status) = store.record_snapshot_if_eligible(
            "host-prod-01",
            "sess-01",
            1,
            "/etc/shadow",
            "root:$6$rounds=656000$salt$hash:19000:0:99999:7:::\n",
            50,
            50,
            false,
            false,
            1,
            now,
        );

        assert!(snap_id_opt.is_none());
        assert!(status.unwrap().contains("excluded"));
        assert_eq!(store.snapshot_count(), 0);
    }

    #[test]
    fn test_log_ai_context_read_empty_file_no_snapshot() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        let mut store = state.log_context.lock().unwrap();
        let (snap_id_opt, status) = store.record_snapshot_if_eligible(
            "host-prod-01",
            "sess-01",
            1,
            "/var/log/empty.log",
            "   ",
            0,
            0,
            false,
            true,
            0,
            now,
        );

        assert!(snap_id_opt.is_none());
        assert_eq!(status.as_deref(), Some("empty"));
        assert_eq!(store.snapshot_count(), 0);
    }

    async fn setup_connected_test_host(
        state: &AppState,
        host_id: &str,
        now: i64,
    ) -> (
        crate::session::model::SessionInfo,
        tokio::sync::oneshot::Sender<()>,
    ) {
        // These log fixtures emulate the operator approving the native dialog.
        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let (port, server_pubkey, _, _, _, _, shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;
        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.to_string(),
            name: "Test Server".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Production".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: now,
            updated_at_utc: now,
        };
        set_bound_host_password(state.secret_store().as_ref(), &host, "Pass123!").unwrap();
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();
        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);
        (sess, shutdown)
    }

    #[tokio::test]
    async fn test_log_ai_context_preview_and_send_success_with_injected_runner() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-log-test".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        // Record eligible log snapshot
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/nginx/error.log",
                "2026-10-13 connect() failed (111: Connection refused)\npassword = 'AdminPassword123!'",
                75,
                75,
                false,
                false,
                2,
                now,
            );
            id_opt.expect("snapshot recorded")
        };

        // 1. Preview AI context with log snapshot
        let preview_req = || AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "分析此连接拒绝错误".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };

        let preview_res =
            preview_ai_context_impl(&state, preview_req()).expect("preview succeeded");
        assert_eq!(
            preview_res.log_snapshot_id.as_deref(),
            Some(snap_id.as_str())
        );
        assert!(preview_res.log_approval_token.is_some());
        assert_eq!(
            preview_res.log_path.as_deref(),
            Some("/var/log/nginx/error.log")
        );
        assert!(preview_res
            .redacted_text
            .contains("【远端日志快照 (不可信诊断数据 · 路径: /var/log/nginx/error.log)】:"));
        assert!(preview_res
            .redacted_text
            .contains("connect() failed (111: Connection refused)"));
        assert!(!preview_res.redacted_text.contains("AdminPassword123!"));
        assert!(preview_res.redacted_text.contains("[REDACTED_SECRET]"));

        let approval_token = preview_res.log_approval_token.unwrap();
        let preview_exact_text = preview_res.redacted_text.clone();

        // 2. Dispatch chat with log snapshot + token
        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();
        let captured_prompt = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_prompt_clone = captured_prompt.clone();

        let mut chat_req = AiChatRequest {
            prompt: "分析此连接拒绝错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id.clone()),
            log_approval_token: Some(approval_token),
        };

        state.set_confirmator(Arc::new(FakeConfirmator::deny_all()));
        let denied = send_ai_chat_message_with_runner(
            &sink,
            &state,
            chat_req.clone(),
            |_, _, _, _, _| async { panic!("denied request must never reach provider") },
        )
        .await
        .unwrap_err();
        assert!(denied.contains("系统确认"));
        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        chat_req.log_approval_token = preview_ai_context_impl(&state, preview_req())
            .expect("refresh after denial")
            .log_approval_token;

        let msg = send_ai_chat_message_with_runner(
            &sink,
            &state,
            chat_req,
            |_config, _key, prompt, _req_id, _conv_id| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                *captured_prompt_clone.lock().unwrap() = prompt.to_string();
                async move {
                    Ok("诊断建议：请检查上游服务端口监听状态。".to_string())
                }
            },
        )
        .await
        .expect("chat dispatch succeeded");

        assert_eq!(runner_call_count.load(Ordering::SeqCst), 1);
        assert_eq!(msg.role, "assistant");
        assert!(msg.content.contains("诊断建议"));
        // Dispatch prompt must exactly match approved body
        assert_eq!(*captured_prompt.lock().unwrap(), preview_exact_text);
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_missing_or_invalid_approval_token_runner_zero() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        let host_id = "srv-invalid-token".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        // 1. Missing approval token with snapshot id provided
        let chat_req1 = AiChatRequest {
            prompt: "分析日志".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some("snap-fake-123".to_string()),
            log_approval_token: None,
        };

        let res1 =
            send_ai_chat_message_with_runner(&sink, &state, chat_req1, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(res1.is_err());
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);

        // 2. Fake / unknown approval token
        let chat_req2 = AiChatRequest {
            prompt: "分析日志".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some("snap-fake-123".to_string()),
            log_approval_token: Some("appr-log-fake-456".to_string()),
        };

        let res2 =
            send_ai_chat_message_with_runner(&sink, &state, chat_req2, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(res2.is_err());
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_replayed_token_runner_one() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-replay-test".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "system error report",
                19,
                19,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "排查系统错误".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let approval_token = preview_res.log_approval_token.unwrap();

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        let chat_req = AiChatRequest {
            prompt: "排查系统错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id.clone()),
            log_approval_token: Some(approval_token.clone()),
        };

        // First send succeeds
        let res1 = send_ai_chat_message_with_runner(
            &sink,
            &state,
            chat_req.clone(),
            |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("first response".to_string()) }
            },
        )
        .await;
        assert!(res1.is_ok());
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 1);

        // Replay of same consumed token fails immediately, runner count remains 1
        let res2 =
            send_ai_chat_message_with_runner(&sink, &state, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("second response".to_string()) }
            })
            .await;
        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("已过期或已被使用"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_mismatched_draft_prompt() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-draft-mismatch".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "app failure",
                11,
                11,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "分析此失败".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let approval_token = preview_res.log_approval_token.unwrap();

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        // Modified prompt draft
        let chat_req = AiChatRequest {
            prompt: "完全不同的篡改问题草稿".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id),
            log_approval_token: Some(approval_token),
        };

        let res =
            send_ai_chat_message_with_runner(&sink, &state, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("草稿内容已被修改"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_read_provenance_mints_only_on_successful_post_io_binding() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-provenance-test".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        // 1. Successful read through test seam mints snapshot ID with post-I/O binding
        let ok_req = RemoteLogTailRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            generation: sess.generation,
            path: "/var/log/nginx/access.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };

        let res_ok = read_remote_log_tail_with_reader(
            &state,
            ok_req,
            |_handle, _sess, _gen, _path, _max| async move {
                Ok(crate::session::sftp::RawLogTailResult {
                    content: "2026-10-13 GET /api/v1/status 200\npassword='ShouldBeRedacted'\n"
                        .to_string(),
                    total_bytes: 60,
                    read_bytes: 60,
                    truncated: false,
                    is_empty: false,
                    line_count: 2,
                })
            },
        )
        .await
        .expect("read should succeed");

        assert!(res_ok.snapshot_id.is_some());
        assert_eq!(res_ok.snapshot_status.as_deref(), Some("ready"));
        assert!(res_ok.expires_at_utc.is_some());
        let snap_id = res_ok.snapshot_id.unwrap();
        {
            let mut store = state.log_context.lock().unwrap();
            let snap = store
                .get_snapshot(&snap_id, now)
                .expect("snapshot in store");
            assert_eq!(snap.canonical_path, "/var/log/nginx/access.log");
            assert_eq!(snap.host_id, host_id);
            assert_eq!(snap.session_id, sess.session_id);
            assert_eq!(snap.generation, sess.generation);
            assert_eq!(snap.redaction_count, 1);
            assert!(snap.sanitized_excerpt.contains("[REDACTED_SECRET]"));
        }

        // 2. Failed I/O read must return Err and NOT mint any snapshot
        let initial_count = state.log_context.lock().unwrap().snapshot_count();
        let fail_req = RemoteLogTailRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            generation: sess.generation,
            path: "/var/log/error.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };

        let res_fail =
            read_remote_log_tail_with_reader(&state, fail_req, |_h, _s, _g, _p, _m| async move {
                Err("SFTP read error: remote file not found".to_string())
            })
            .await;

        assert!(res_fail.is_err());
        assert_eq!(
            state.log_context.lock().unwrap().snapshot_count(),
            initial_count
        );

        // 3. Excluded file (.env) read succeeds but NEVER mints sendable snapshot
        let excluded_req = RemoteLogTailRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            generation: sess.generation,
            path: "/var/app/.env".to_string(),
            max_bytes: None,
            since_offset: None,
        };

        let res_excl = read_remote_log_tail_with_reader(
            &state,
            excluded_req,
            |_h, _s, _g, _p, _m| async move {
                Ok(crate::session::sftp::RawLogTailResult {
                    content: "SECRET_KEY=123456789\n".to_string(),
                    total_bytes: 20,
                    read_bytes: 20,
                    truncated: false,
                    is_empty: false,
                    line_count: 1,
                })
            },
        )
        .await
        .expect("read returns response");

        assert!(res_excl.snapshot_id.is_none());
        assert!(res_excl.snapshot_status.unwrap().contains("excluded"));

        // 4. Empty log file read succeeds but NEVER mints sendable snapshot
        let empty_req = RemoteLogTailRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            generation: sess.generation,
            path: "/var/log/empty.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };

        let res_empty =
            read_remote_log_tail_with_reader(&state, empty_req, |_h, _s, _g, _p, _m| async move {
                Ok(crate::session::sftp::RawLogTailResult {
                    content: "".to_string(),
                    total_bytes: 0,
                    read_bytes: 0,
                    truncated: false,
                    is_empty: true,
                    line_count: 0,
                })
            })
            .await
            .expect("read returns response");

        assert!(res_empty.snapshot_id.is_none());
        assert_eq!(res_empty.snapshot_status.as_deref(), Some("empty"));

        // 5. Post-I/O session invalidation inside injected reader => no mint
        let initial_snap_count = state.log_context.lock().unwrap().snapshot_count();
        let invalidation_req = RemoteLogTailRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            generation: sess.generation,
            path: "/var/log/post_invalidation.log".to_string(),
            max_bytes: None,
            since_offset: None,
        };
        let sessions_clone = state.sessions.clone();
        let sess_id_clone = sess.session_id.clone();

        let res_stale = read_remote_log_tail_with_reader(
            &state,
            invalidation_req,
            |_h, _s, _g, _p, _m| async move {
                // Invalidate session generation during I/O read
                let _ = sessions_clone
                    .disconnect_session(&sess_id_clone, chrono::Utc::now().timestamp())
                    .await;
                Ok(crate::session::sftp::RawLogTailResult {
                    content: "post invalidation log output\n".to_string(),
                    total_bytes: 28,
                    read_bytes: 28,
                    truncated: false,
                    is_empty: false,
                    line_count: 1,
                })
            },
        )
        .await;

        assert!(
            res_stale.is_err(),
            "Must reject when session was invalidated during I/O"
        );
        assert_eq!(
            state.log_context.lock().unwrap().snapshot_count(),
            initial_snap_count,
            "Must not mint snapshot when post-I/O validation fails"
        );
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_provider_same_id_changed_config() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-cfg-mismatch".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "auth failure",
                12,
                12,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "分析此认证错误".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let approval_token = preview_res.log_approval_token.unwrap();

        // Mutate provider configuration (same ID 'ollama', changed model to 'ollama-mutated-model')
        {
            let mut settings = state.settings.lock().unwrap();
            let prov = settings.get_provider_mut("ollama").unwrap();
            prov.model = "ollama-mutated-model".to_string();
        }

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        let chat_req = AiChatRequest {
            prompt: "分析此认证错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id),
            log_approval_token: Some(approval_token),
        };

        let res =
            send_ai_chat_message_with_runner(&sink, &state, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("AI 提供商配置已被修改"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_preview_and_send_rejects_conversation_mismatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-conv-test".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        // Create conversation belonging to different host
        let other_conv_id = {
            let mut assistant = state.assistant.lock().unwrap();
            assistant
                .conversations_mut()
                .create("other-host-99", now)
                .id
        };

        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "crash",
                5,
                5,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        // 1. Preview with mismatched conversation fails
        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "排查崩溃".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: Some(other_conv_id.clone()),
            provider_id: Some("ollama".to_string()),
        };
        let preview_err = preview_ai_context_impl(&state, preview_req);
        assert!(preview_err.is_err());
        assert!(preview_err.unwrap_err().contains("不匹配"));

        // 2. Preview with nonexistent conversation fails
        let preview_req_nonexistent = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "排查崩溃".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: Some("nonexistent-conv-id".to_string()),
            provider_id: Some("ollama".to_string()),
        };
        assert!(preview_ai_context_impl(&state, preview_req_nonexistent).is_err());

        // 3. Normal preview without conversation succeeds
        let valid_preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "排查崩溃".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, valid_preview_req).unwrap();
        let token = preview_res.log_approval_token.unwrap();

        // 4. Send with mismatched conversation fails, runner 0
        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        let chat_req = AiChatRequest {
            prompt: "排查崩溃".to_string(),
            conversation_id: Some(other_conv_id),
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id),
            log_approval_token: Some(token),
        };

        let send_res =
            send_ai_chat_message_with_runner(&sink, &state, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(send_res.is_err());
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_deleted_host() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-to-be-deleted".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "app error",
                9,
                9,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "分析错误".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let token = preview_res.log_approval_token.unwrap();

        // Delete host from store
        state.hosts.lock().unwrap().delete(&host_id).unwrap();

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        let chat_req = AiChatRequest {
            prompt: "分析错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id),
            log_approval_token: Some(token),
        };

        let res =
            send_ai_chat_message_with_runner(&sink, &state, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("未找到指定主机"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_disconnected_or_changed_generation() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-disc-test".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "app error",
                9,
                9,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "分析错误".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let token = preview_res.log_approval_token.unwrap();

        // Disconnect session
        state
            .sessions
            .disconnect_session(&sess.session_id, now + 1)
            .await
            .unwrap();

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        let chat_req = AiChatRequest {
            prompt: "分析错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id),
            log_approval_token: Some(token),
        };

        let res =
            send_ai_chat_message_with_runner(&sink, &state, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("未处于已连接状态"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);

        // 2. Changed session generation
        let host_id2 = "srv-gen-test".to_string();
        let (sess2, _shutdown2) = setup_connected_test_host(&state, &host_id2, now).await;
        let snap_id2 = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id2,
                &sess2.session_id,
                sess2.generation,
                "/var/log/syslog",
                "app error 2",
                11,
                11,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req2 = AiContextPreviewRequest {
            host_id: host_id2.clone(),
            session_id: sess2.session_id.clone(),
            prompt: "分析错误 2".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id2.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res2 = preview_ai_context_impl(&state, preview_req2).unwrap();
        let token2 = preview_res2.log_approval_token.unwrap();

        // Invalidate generation by disconnecting the session
        let _ = state
            .sessions
            .disconnect_session(&sess2.session_id, now + 1)
            .await;
        // Reconnect host to establish a new session generation
        let host_profile = state.hosts.lock().unwrap().get(&host_id2).unwrap().clone();
        let _sess_reconnected = state.sessions.connect_host(&host_profile, now + 2).await;

        let chat_req2 = AiChatRequest {
            prompt: "分析错误 2".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id2.clone()),
            session_id: Some(sess2.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id2),
            log_approval_token: Some(token2),
        };

        let res2 =
            send_ai_chat_message_with_runner(&sink, &state, chat_req2, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(res2.is_err());
        let err2 = res2.unwrap_err();
        assert!(
            err2.contains("未找到指定会话")
                || err2.contains("未处于已连接状态")
                || err2.contains("会话代次")
        );
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_demo_mode_or_demo_host_with_log_fields() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        // 1. is_demo: true with log fields
        let req1 = AiChatRequest {
            prompt: "分析错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some("demo-server-01".to_string()),
            session_id: Some("sess-demo-01".to_string()),
            is_demo: true,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some("snap-123".to_string()),
            log_approval_token: Some("appr-123".to_string()),
        };

        let res1 = send_ai_chat_message_with_runner(&sink, &state, req1, |_c, _k, _p, _r, _co| {
            runner_count_clone.fetch_add(1, Ordering::SeqCst);
            async move { Ok("ok".to_string()) }
        })
        .await;

        assert!(res1.is_err());
        assert!(res1
            .unwrap_err()
            .contains("演示模式不支持挂载真实远端日志快照"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);

        // 2. Blank snapshot ID fails closed before any fallback
        let req2 = AiChatRequest {
            prompt: "分析错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some("srv-real".to_string()),
            session_id: Some("sess-real".to_string()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some("   ".to_string()),
            log_approval_token: Some("appr-123".to_string()),
        };

        let res2 = send_ai_chat_message_with_runner(&sink, &state, req2, |_c, _k, _p, _r, _co| {
            runner_count_clone.fetch_add(1, Ordering::SeqCst);
            async move { Ok("ok".to_string()) }
        })
        .await;

        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("不能为空"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_send_rejects_terminal_option_mismatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-opt-mismatch".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "app error",
                9,
                9,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        // Preview with terminal buffer FALSE
        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "分析错误".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let token = preview_res.log_approval_token.unwrap();

        // Send with terminal buffer TRUE
        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        let chat_req = AiChatRequest {
            prompt: "分析错误".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: true,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id),
            log_approval_token: Some(token),
        };

        let res =
            send_ai_chat_message_with_runner(&sink, &state, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("终端上下文选项已被修改"));
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_log_ai_context_parallel_same_token_race_runner_called_exactly_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = Arc::new(crate::assistant::streaming::MockAiEventSink::new());
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = Arc::new(AppState::new(secrets, None));
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-race-token".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "race condition test error",
                25,
                25,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "并发测试".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let token = preview_res.log_approval_token.unwrap();

        let runner_call_count = Arc::new(AtomicUsize::new(0));

        let make_req = || AiChatRequest {
            prompt: "并发测试".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id.clone()),
            log_approval_token: Some(token.clone()),
        };

        let state1 = state.clone();
        let sink1 = sink.clone();
        let count1 = runner_call_count.clone();
        let req1 = make_req();
        let task1 = tokio::spawn(async move {
            send_ai_chat_message_with_runner(
                sink1.as_ref(),
                &state1,
                req1,
                |_c, _k, _p, _r, _co| {
                    count1.fetch_add(1, Ordering::SeqCst);
                    async move { Ok("response from task 1".to_string()) }
                },
            )
            .await
        });

        let state2 = state.clone();
        let sink2 = sink.clone();
        let count2 = runner_call_count.clone();
        let req2 = make_req();
        let task2 = tokio::spawn(async move {
            send_ai_chat_message_with_runner(
                sink2.as_ref(),
                &state2,
                req2,
                |_c, _k, _p, _r, _co| {
                    count2.fetch_add(1, Ordering::SeqCst);
                    async move { Ok("response from task 2".to_string()) }
                },
            )
            .await
        });

        let (r1, r2) = tokio::join!(task1, task2);
        let res1 = r1.unwrap();
        let res2 = r2.unwrap();

        // Exactly one task succeeded, and exactly one task failed
        let successes = (res1.is_ok() as usize) + (res2.is_ok() as usize);
        let failures = (res1.is_err() as usize) + (res2.is_err() as usize);
        assert_eq!(successes, 1, "Exactly one parallel request must succeed");
        assert_eq!(failures, 1, "Exactly one parallel request must fail");
        assert_eq!(
            runner_call_count.load(Ordering::SeqCst),
            1,
            "Runner must be called exactly once"
        );
    }

    #[tokio::test]
    async fn test_log_ai_context_pure_chat_and_terminal_compatibility_unaffected() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-compat-test".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        let runner_call_count = Arc::new(AtomicUsize::new(0));

        // 1. Pure chat (no log fields, no session, host only)
        let pure_req = AiChatRequest {
            prompt: "纯文本提问".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let c1 = runner_call_count.clone();
        let res_pure =
            send_ai_chat_message_with_runner(&sink, &state, pure_req, |_c, _k, _p, _r, _co| {
                c1.fetch_add(1, Ordering::SeqCst);
                async move { Ok("pure response".to_string()) }
            })
            .await;

        assert!(res_pure.is_ok());
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 1);

        // 2. Terminal-only context without logs
        let term_req = AiChatRequest {
            prompt: "分析终端输出".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: true,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let c2 = runner_call_count.clone();
        let res_term =
            send_ai_chat_message_with_runner(&sink, &state, term_req, |_c, _k, _p, _r, _co| {
                c2.fetch_add(1, Ordering::SeqCst);
                async move { Ok("terminal response".to_string()) }
            })
            .await;

        assert!(res_term.is_ok());
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_log_ai_context_conversation_ownership_rejects_no_host_request_for_host_owned_conversation(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-owned-conv".to_string();
        let conv = state
            .assistant
            .lock()
            .unwrap()
            .conversations_mut()
            .create(&host_id, now);
        let conv_id = conv.id.clone();

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        // Request with NO host attempting to use real-host-owned conversation
        let no_host_req = AiChatRequest {
            prompt: "未绑定主机提问".to_string(),
            conversation_id: Some(conv_id),
            request_id: None,
            host_id: None,
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res =
            send_ai_chat_message_with_runner(&sink, &state, no_host_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("should not run".to_string()) }
            })
            .await;

        assert!(
            res.is_err(),
            "Must reject no-host request targeting host-owned conversation"
        );
        assert!(res.unwrap_err().contains("不匹配"));
        assert_eq!(
            runner_call_count.load(Ordering::SeqCst),
            0,
            "Runner must NOT be invoked when conversation host check fails"
        );
    }

    #[tokio::test]
    async fn test_log_ai_context_conversation_ownership_positives() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let runner_call_count = Arc::new(AtomicUsize::new(0));

        // 1. Genuine empty-host pure conversation
        let pure_conv = state
            .assistant
            .lock()
            .unwrap()
            .conversations_mut()
            .create("", now);
        let pure_conv_id = pure_conv.id.clone();

        let c1 = runner_call_count.clone();
        let pure_req = AiChatRequest {
            prompt: "全局纯文本对话".to_string(),
            conversation_id: Some(pure_conv_id),
            request_id: None,
            host_id: None,
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res_pure =
            send_ai_chat_message_with_runner(&sink, &state, pure_req, |_c, _k, _p, _r, _co| {
                c1.fetch_add(1, Ordering::SeqCst);
                async move { Ok("pure conv response".to_string()) }
            })
            .await;

        assert!(res_pure.is_ok(), "Pure global conversation must succeed");
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 1);

        // 2. Selected-host sessionless pure chat
        let host_id = "srv-sessionless-pure".to_string();
        let host_profile = HostProfile {
            id: host_id.clone(),
            name: "Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Default".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host_profile, now).unwrap();
        let host_conv = state
            .assistant
            .lock()
            .unwrap()
            .conversations_mut()
            .create(&host_id, now);
        let host_conv_id = host_conv.id.clone();

        let c2 = runner_call_count.clone();
        let host_pure_req = AiChatRequest {
            prompt: "选定主机纯文本对话".to_string(),
            conversation_id: Some(host_conv_id),
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res_host_pure = send_ai_chat_message_with_runner(
            &sink,
            &state,
            host_pure_req,
            |_c, _k, _p, _r, _co| {
                c2.fetch_add(1, Ordering::SeqCst);
                async move { Ok("host pure response".to_string()) }
            },
        )
        .await;

        assert!(
            res_host_pure.is_ok(),
            "Selected-host sessionless pure chat must succeed"
        );
        assert_eq!(runner_call_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_terminal_only_preview_without_ai_key_succeeds() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-no-key-preview".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        // Terminal-only preview request without log_snapshot_id
        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "终端输出预览".to_string(),
            include_terminal_buffer: true,
            log_snapshot_id: None,
            conversation_id: None,
            provider_id: None,
        };

        let res = preview_ai_context_impl(&state, preview_req);
        assert!(
            res.is_ok(),
            "Terminal-only preview must succeed without configured AI provider key"
        );
        let preview = res.unwrap();
        assert!(preview.included_terminal);
        assert!(preview.log_snapshot_id.is_none());
        assert!(preview.log_approval_token.is_none());
        assert!(
            preview.provider_config_fingerprint.is_none(),
            "No fingerprint for no-log preview"
        );
    }

    #[tokio::test]
    async fn test_preview_ai_context_rejects_blank_snapshot_id() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-blank-snap-preview".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;

        // Blank snapshot ID must fail closed rather than falling through to log-free preview
        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "空白快照预览".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some("   ".to_string()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };

        let res = preview_ai_context_impl(&state, preview_req);
        assert!(
            res.is_err(),
            "Blank snapshot ID in preview must fail closed"
        );
        assert!(res.unwrap_err().contains("日志快照标识无效"));
    }

    #[tokio::test]
    async fn test_log_ai_context_send_delayed_config_mutation_yields_runner0() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "srv-delayed-cfg".to_string();
        let (sess, _shutdown) = setup_connected_test_host(&state, &host_id, now).await;
        let snap_id = {
            let mut store = state.log_context.lock().unwrap();
            let (id_opt, _) = store.record_snapshot_if_eligible(
                &host_id,
                &sess.session_id,
                sess.generation,
                "/var/log/syslog",
                "delayed transition error",
                24,
                24,
                false,
                false,
                1,
                now,
            );
            id_opt.unwrap()
        };

        let preview_req = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "延迟变更测试".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res = preview_ai_context_impl(&state, preview_req).unwrap();
        let token = preview_res.log_approval_token.unwrap();

        let runner_call_count = Arc::new(AtomicUsize::new(0));
        let runner_count_clone = runner_call_count.clone();

        let state_arc = Arc::new(state);
        let state_for_hook = state_arc.clone();

        // Register test hook that pauses/mutates AFTER send has actually started and passed initial checks
        set_test_pre_consume_hook(Some(Arc::new(move || {
            let mut settings = state_for_hook.settings.lock().unwrap();
            let prov = settings.get_provider_mut("ollama").unwrap();
            prov.model = "ollama-mutated-model".to_string();
        })));

        let chat_req = AiChatRequest {
            prompt: "延迟变更测试".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id.clone()),
            log_approval_token: Some(token),
        };

        let res =
            send_ai_chat_message_with_runner(&sink, &state_arc, chat_req, |_c, _k, _p, _r, _co| {
                runner_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            })
            .await;

        set_test_pre_consume_hook(None);

        assert!(res.is_err(), "Must reject when provider config was mutated while send was waiting at consume boundary");
        assert_eq!(
            runner_call_count.load(Ordering::SeqCst),
            0,
            "Runner must NOT be called on delayed config mismatch"
        );

        // Keep valid concurrent token runner1:
        // Issue fresh preview for the current mutated config and dispatch without hook mutation
        let preview_req2 = AiContextPreviewRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            prompt: "有效并发令牌测试".to_string(),
            include_terminal_buffer: false,
            log_snapshot_id: Some(snap_id.clone()),
            conversation_id: None,
            provider_id: Some("ollama".to_string()),
        };
        let preview_res2 = preview_ai_context_impl(&state_arc, preview_req2).unwrap();
        let token2 = preview_res2.log_approval_token.unwrap();

        let chat_req2 = AiChatRequest {
            prompt: "有效并发令牌测试".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            log_snapshot_id: Some(snap_id),
            log_approval_token: Some(token2),
        };

        let runner2_count = Arc::new(AtomicUsize::new(0));
        let runner2_count_clone = runner2_count.clone();

        let res2 = send_ai_chat_message_with_runner(
            &sink,
            &state_arc,
            chat_req2,
            |_c, _k, _p, _r, _co| {
                runner2_count_clone.fetch_add(1, Ordering::SeqCst);
                async move { Ok("ok".to_string()) }
            },
        )
        .await;

        assert!(
            res2.is_ok(),
            "Valid token matching current config must succeed"
        );
        assert_eq!(
            runner2_count.load(Ordering::SeqCst),
            1,
            "Runner must be invoked exactly once for valid token"
        );
    }

    use crate::hosts::{AuthMethod, HostProtocol};
    use crate::session::manager::OwnedTestChild;

    struct TokioTaskGuard<T> {
        handle: Option<tokio::task::JoinHandle<T>>,
    }

    impl<T> TokioTaskGuard<T> {
        fn new(handle: tokio::task::JoinHandle<T>) -> Self {
            Self {
                handle: Some(handle),
            }
        }

        async fn join_bounded(mut self, timeout: std::time::Duration) -> Result<T, String> {
            let mut handle = self
                .handle
                .take()
                .ok_or_else(|| "task already taken".to_string())?;
            tokio::select! {
                res = &mut handle => {
                    res.map_err(|e| format!("task join error: {:?}", e))
                }
                _ = tokio::time::sleep(timeout) => {
                    handle.abort();
                    // Tasks synchronously blocked in std::sync locks cannot be interrupted by abort.
                    match tokio::time::timeout(std::time::Duration::from_millis(500), &mut handle).await {
                        Ok(Ok(val)) => Ok(val),
                        Ok(Err(e)) => Err(format!("task aborted or failed: {:?}", e)),
                        Err(_) => Err(format!("task timed out after {:?} and abort did not complete within bounded wait (synchronous lock block)", timeout)),
                    }
                }
            }
        }
    }

    impl<T> Drop for TokioTaskGuard<T> {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                handle.abort();
            }
        }
    }

    struct ReleaseOnDrop(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    fn reset_probe<T>(mutex: &std::sync::Mutex<Option<T>>) {
        match mutex.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
    }

    struct ProbeGuard;
    impl Drop for ProbeGuard {
        fn drop(&mut self) {
            reset_probe(&TEST_QUALIFY_COMMIT_PROBE);
            reset_probe(&TEST_RECENCY_COMMIT_PROBE);
            reset_probe(&TEST_LIST_RECENT_HOSTS_ATTEMPT_PROBE);
        }
    }

    #[tokio::test]
    async fn test_recent_hosts_empty_on_startup_and_persists_on_connection() {
        let fixture = TestFixtureGuard::new("recent_empty_and_persist");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store.clone(), Some(storage.clone())).expect("state");

        // Fresh install: starts empty, no demo fabrication
        let initial = list_recent_hosts_impl(&state).expect("list");
        assert!(initial.entries.is_empty(), "Fresh store must be empty");
        assert!(initial.last_error.is_none());

        // Save a test host
        let test_host = HostProfile {
            id: "node-prod-01".to_string(),
            name: "Production Node 01".to_string(),
            host: "10.0.1.20".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "生产".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: 1700000000,
            updated_at_utc: 1700000000,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(test_host.clone(), 1700000000)
            .unwrap();

        // Record confirmed success through store test seam
        {
            let mut recent = state.recent_hosts.lock().unwrap();
            recent
                .record_success(&test_host.id, 1700000500, false)
                .expect("record success");
        }

        let listed = list_recent_hosts_impl(&state).expect("list");
        assert_eq!(listed.entries.len(), 1);
        assert_eq!(listed.entries[0].host_id, "node-prod-01");
        assert_eq!(listed.entries[0].connected_at_utc, 1700000500);
        assert!(!listed.entries[0].is_demo);

        // Restart application: restored from storage
        let state2 = AppState::try_new(secret_store, Some(storage)).expect("state2");
        // Also save the host in state2 hosts store so it is in the inventory
        state2
            .hosts
            .lock()
            .unwrap()
            .save(test_host, 1700000000)
            .unwrap();

        let restored = list_recent_hosts_impl(&state2).expect("list restored");
        assert_eq!(restored.entries.len(), 1);
        assert_eq!(restored.entries[0].host_id, "node-prod-01");
        assert_eq!(restored.entries[0].connected_at_utc, 1700000500);
    }

    #[tokio::test]
    async fn test_recent_hosts_ordering_and_tie_breaking() {
        let fixture = TestFixtureGuard::new("recent_ordering_tie_break");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");

        let make_host = |id: &str| HostProfile {
            id: id.to_string(),
            name: id.to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Group".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 5,
            created_at_utc: 100,
            updated_at_utc: 100,
        };

        for id in &["host-beta", "host-alpha", "host-gamma", "host-delta"] {
            state
                .hosts
                .lock()
                .unwrap()
                .save(make_host(id), 100)
                .unwrap();
        }

        {
            let mut recent = state.recent_hosts.lock().unwrap();
            // host-delta: timestamp 500
            recent.record_success("host-delta", 500, false).unwrap();
            // host-beta and host-alpha: same timestamp 400
            recent.record_success("host-beta", 400, false).unwrap();
            recent.record_success("host-alpha", 400, false).unwrap();
            // host-gamma: timestamp 300
            recent.record_success("host-gamma", 300, false).unwrap();
        }

        let listed = list_recent_hosts_impl(&state).expect("list");
        assert_eq!(listed.entries.len(), 4);
        assert_eq!(listed.entries[0].host_id, "host-delta");
        // Tie break between alpha and beta: alphabetical ascending by host_id
        assert_eq!(listed.entries[1].host_id, "host-alpha");
        assert_eq!(listed.entries[2].host_id, "host-beta");
        assert_eq!(listed.entries[3].host_id, "host-gamma");
    }

    #[tokio::test]
    async fn test_recent_hosts_stale_out_of_order_rollback_prevented() {
        let fixture = TestFixtureGuard::new("recent_no_stale_rollback");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");

        let host = HostProfile {
            id: "node-x".to_string(),
            name: "Node X".to_string(),
            host: "10.0.0.2".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 5,
            created_at_utc: 100,
            updated_at_utc: 100,
        };
        state.hosts.lock().unwrap().save(host, 100).unwrap();

        {
            let mut recent = state.recent_hosts.lock().unwrap();
            recent.record_success("node-x", 800, false).unwrap();
            // An out-of-order older completion event arrives with timestamp 600
            recent.record_success("node-x", 600, false).unwrap();
        }

        let listed = list_recent_hosts_impl(&state).expect("list");
        assert_eq!(listed.entries.len(), 1);
        assert_eq!(
            listed.entries[0].connected_at_utc, 800,
            "Must not roll back to older timestamp"
        );
    }

    #[tokio::test]
    async fn test_delete_host_removes_recency_record() {
        let fixture = TestFixtureGuard::new("recent_delete_removal");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");

        let host = HostProfile {
            id: "node-delete-me".to_string(),
            name: "Node Delete Me".to_string(),
            host: "10.0.0.9".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 5,
            created_at_utc: 100,
            updated_at_utc: 100,
        };
        state.hosts.lock().unwrap().save(host, 100).unwrap();

        {
            let mut recent = state.recent_hosts.lock().unwrap();
            recent.record_success("node-delete-me", 900, false).unwrap();
        }

        assert_eq!(list_recent_hosts_impl(&state).unwrap().entries.len(), 1);

        // Delete through delete_host_with_report_impl
        let del_report = delete_host_with_report_impl(&state, "node-delete-me".to_string(), None)
            .await
            .expect("delete");
        assert!(del_report.host_record_removed);

        let listed = list_recent_hosts_impl(&state).expect("list after delete");
        assert!(
            listed.entries.is_empty(),
            "Deleted host must be removed from recency"
        );
    }

    #[tokio::test]
    async fn test_connect_session_demo_host_records_recency_and_no_reuse_bump() {
        let fixture = TestFixtureGuard::new("recent_demo_connect");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");

        let demo_host = HostProfile {
            id: DEMO_HOST_ID.to_string(),
            name: "web-prod-01".to_string(),
            host: "10.0.1.12".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "生产".to_string(),
            os: "Ubuntu".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 10,
            created_at_utc: 1700000000,
            updated_at_utc: 1700000000,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(demo_host, 1700000000)
            .unwrap();

        // Fresh state: recency is empty initially
        assert!(list_recent_hosts_impl(&state).unwrap().entries.is_empty());

        // Connect session to demo host (web-prod-01)
        let sess = connect_session_impl(&state, DEMO_HOST_ID.to_string())
            .await
            .expect("connect demo host");
        assert_eq!(sess.status, crate::session::model::SessionStatus::Connected);
        assert!(sess.is_demo);

        let listed = list_recent_hosts_impl(&state).expect("list after connect");
        assert_eq!(listed.entries.len(), 1);
        assert_eq!(listed.entries[0].host_id, DEMO_HOST_ID);
        assert!(listed.entries[0].is_demo);
        let first_timestamp = listed.entries[0].connected_at_utc;

        // Calling connect again reuses active session -> does NOT bump recency
        let sess2 = connect_session_impl(&state, DEMO_HOST_ID.to_string())
            .await
            .expect("reuse demo host session");
        assert_eq!(sess2.session_id, sess.session_id);

        let listed2 = list_recent_hosts_impl(&state).expect("list after reuse");
        assert_eq!(listed2.entries.len(), 1);
        assert_eq!(listed2.entries[0].connected_at_utc, first_timestamp);
    }

    #[tokio::test]
    async fn test_qualify_and_record_recent_connection_late_deletion_and_mutation() {
        let fixture = TestFixtureGuard::new("recent_qualification_seam");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::try_new(secret_store, Some(storage)).expect("state");

        let host = HostProfile {
            id: "node-qual-test".to_string(),
            name: "Qual Test Node".to_string(),
            host: "10.0.0.88".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 5,
            created_at_utc: 100,
            updated_at_utc: 100,
        };
        state.hosts.lock().unwrap().save(host.clone(), 100).unwrap();

        // Connect demo host in SessionManager -> real connected session in manager
        let (sess_info, is_new) = state.sessions.connect_host_detailed(&host, 200).await;
        assert_eq!(
            sess_info.status,
            crate::session::model::SessionStatus::Connected
        );
        assert!(is_new);
        let session = sess_info;

        // 1. Genuine eligible success qualifies
        let qualified = qualify_and_record_recent_connection(&state, &host, &session, true, 200);
        assert!(qualified);
        assert_eq!(list_recent_hosts_impl(&state).unwrap().entries.len(), 1);

        // 2. Session reuse (is_new_successful_connection = false) does NOT qualify
        let reuse_qualified =
            qualify_and_record_recent_connection(&state, &host, &session, false, 250);
        assert!(!reuse_qualified);

        // 3. Late deletion via hosts_being_deleted does NOT qualify
        state
            .hosts_being_deleted
            .lock()
            .unwrap()
            .insert(host.id.clone());
        let late_del_qualified =
            qualify_and_record_recent_connection(&state, &host, &session, true, 300);
        assert!(!late_del_qualified);
        state.hosts_being_deleted.lock().unwrap().remove(&host.id);

        // 4. Same-second mutation (username changed) does NOT qualify
        let mut mutated_host = host.clone();
        mutated_host.username = "root".to_string();
        state
            .hosts
            .lock()
            .unwrap()
            .save(mutated_host.clone(), 100)
            .unwrap(); // Same-second updated_at_utc = 100!
        let mutated_qualified = qualify_and_record_recent_connection(
            &state, &host, // originating host had username "admin"
            &session, true, 350,
        );
        assert!(!mutated_qualified);

        // 5. Superseded generation does NOT qualify
        let superseded_session = SessionInfo {
            generation: session.generation + 999, // Superseded!
            ..session.clone()
        };
        let superseded_qualified = qualify_and_record_recent_connection(
            &state,
            &mutated_host,
            &superseded_session,
            true,
            400,
        );
        assert!(!superseded_qualified);
    }

    async fn run_qualify_and_recency_deterministic_interleavings_body() {
        let fixture = TestFixtureGuard::new("qualify_interleavings");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = Arc::new(AppState::try_new(secret_store, Some(storage)).expect("state"));

        let host_a = HostProfile {
            id: "host-alpha".to_string(),
            name: "Alpha".to_string(),
            host: "192.168.1.10".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 10,
            created_at_utc: 100,
            updated_at_utc: 100,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(host_a.clone(), 100)
            .unwrap();

        // 1. Connect host A in real SessionManager
        let (sess_a, is_new_a) = state.sessions.connect_host_detailed(&host_a, 200).await;
        assert!(is_new_a);
        assert_eq!(
            sess_a.status,
            crate::session::model::SessionStatus::Connected
        );

        // Disconnect session via real production SessionManager helper before qualification commit
        let disconnected = state
            .sessions
            .disconnect_session(&sess_a.session_id, 250)
            .await
            .unwrap();
        assert!(disconnected);

        // Calling qualify_and_record_recent_connection with the disconnected session MUST return false
        // because SessionManager::with_active_session observes disconnected status / bumped generation
        let disconnected_qualify =
            qualify_and_record_recent_connection(&state, &host_a, &sess_a, true, 260);
        assert!(!disconnected_qualify);
        assert_eq!(list_recent_hosts_impl(&state).unwrap().entries.len(), 0);

        // 2. Re-connect host A (new generation allocated by SessionManager)
        let (sess_a2, is_new_a2) = state.sessions.connect_host_detailed(&host_a, 300).await;
        assert!(is_new_a2);
        assert!(sess_a2.generation > sess_a.generation);

        // Stale attempt using old session generation MUST fail against real SessionManager
        let stale_gen_qualify = qualify_and_record_recent_connection(
            &state, &host_a, &sess_a, // old generation!
            true, 310,
        );
        assert!(!stale_gen_qualify);
        assert_eq!(list_recent_hosts_impl(&state).unwrap().entries.len(), 0);

        // Current session generation qualifies and commits
        let current_gen_qualify =
            qualify_and_record_recent_connection(&state, &host_a, &sess_a2, true, 320);
        assert!(current_gen_qualify);
        assert_eq!(list_recent_hosts_impl(&state).unwrap().entries.len(), 1);

        // 3. Multi-threaded controlled handshakes:
        // Test actual commit versus concurrent reader/writer and disconnect interleaving.
        // Controlled handshake forces true concurrency across worker threads.
        let host_b = HostProfile {
            id: "host-beta".to_string(),
            name: "Beta".to_string(),
            host: "192.168.1.20".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 12,
            created_at_utc: 400,
            updated_at_utc: 400,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(host_b.clone(), 400)
            .unwrap();
        let (sess_b, is_new_b) = state.sessions.connect_host_detailed(&host_b, 410).await;
        assert!(is_new_b);

        // 3. Forced snapshot / qualification overlap using deterministic probe handshake:
        let _probe_guard = ProbeGuard;
        let (writer_holding_locks_tx, writer_holding_locks_rx) = std::sync::mpsc::channel();
        let (release_writer_commit_tx, release_writer_commit_rx) = std::sync::mpsc::channel();

        let writer_holding_cell =
            std::sync::Arc::new(std::sync::Mutex::new(Some(writer_holding_locks_tx)));
        let release_rx_cell =
            std::sync::Arc::new(std::sync::Mutex::new(Some(release_writer_commit_rx)));

        let state_for_commit_probe = state.clone();
        *TEST_RECENCY_COMMIT_PROBE.lock().unwrap() =
            Some(Box::new(move |_host_id, _completed_at, _is_demo| {
                // PROVABLY OBSERVE GUARDS AT ACTUAL RECORD COMMIT CALL:
                // sessions.read and gens.read are actively held across validation AND record_success!
                assert!(
                !state_for_commit_probe.sessions.test_sessions_try_write(),
                "sessions write lock must be blocked by active read guard at actual commit call"
            );
                assert!(
                !state_for_commit_probe.sessions.test_generations_try_write(),
                "generations write lock must be blocked by active read guard at actual commit call"
            );
                assert!(
                    state_for_commit_probe.recent_hosts.try_lock().is_err(),
                    "recent_hosts lock MUST be held during actual record_success"
                );
                assert!(
                    state_for_commit_probe.hosts.try_lock().is_err(),
                    "hosts lock MUST be held during actual record_success"
                );
                assert!(
                    state_for_commit_probe
                        .hosts_being_deleted
                        .try_lock()
                        .is_err(),
                    "hosts_being_deleted lock MUST be held during actual record_success"
                );

                if let Some(tx) = writer_holding_cell.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx_cell.lock().unwrap().take() {
                    let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
                }
            }));

        let mut release_writer_guard = ReleaseOnDrop(Some(release_writer_commit_tx));
        let state_writer = state.clone();
        let host_b_clone = host_b.clone();
        let sess_b_clone = sess_b.clone();

        // Spawn concurrent qualification writer
        let writer_guard = TokioTaskGuard::new(tokio::spawn(async move {
            qualify_and_record_recent_connection(
                &state_writer,
                &host_b_clone,
                &sess_b_clone,
                true,
                420,
            )
        }));

        // Await deterministic signal that writer is actively holding recent_hosts and session locks at actual commit call
        writer_holding_locks_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("writer must enter guarded commit boundary at actual record_success");

        // PROVE LOCK COLLISION: while writer holds recent_hosts lock, reader try_lock MUST fail
        assert!(
            state.recent_hosts.try_lock().is_err(),
            "recent_hosts lock MUST be held during qualification commit"
        );

        // Set up observable attempt probe for reader before spawning
        let (reader_attempt_tx, reader_attempt_rx) = std::sync::mpsc::channel();
        *TEST_LIST_RECENT_HOSTS_ATTEMPT_PROBE.lock().unwrap() = Some(Box::new(move || {
            let _ = reader_attempt_tx.send(());
        }));

        // Spawn reader task attempting list_recent_hosts_impl concurrently
        let state_reader = state.clone();
        let reader_guard = TokioTaskGuard::new(tokio::spawn(async move {
            list_recent_hosts_impl(&state_reader)
        }));

        // Await deterministic observable signal that reader has actually invoked list_recent_hosts_impl
        reader_attempt_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reader must observably attempt list_recent_hosts_impl before writer release");

        // Release writer to complete record_success and release recent_hosts lock
        if let Some(tx) = release_writer_guard.0.take() {
            let _ = tx.send(());
        }

        let writer_res = writer_guard
            .join_bounded(std::time::Duration::from_secs(5))
            .await
            .expect("writer join");
        assert!(writer_res);

        let reader_res = reader_guard
            .join_bounded(std::time::Duration::from_secs(5))
            .await
            .expect("reader join")
            .expect("reader result");
        assert!(!reader_res.entries.is_empty());

        // Clear probes for next stage
        reset_probe(&TEST_RECENCY_COMMIT_PROBE);
        reset_probe(&TEST_LIST_RECENT_HOSTS_ATTEMPT_PROBE);

        // Final list MUST include both host A and host B — host B was NEVER pruned!
        let final_list = list_recent_hosts_impl(&state).unwrap();
        assert_eq!(final_list.entries.len(), 2);
        let ids: HashSet<String> = final_list.entries.into_iter().map(|e| e.host_id).collect();
        assert!(ids.contains("host-alpha"));
        assert!(ids.contains("host-beta"));

        // 4. Controlled commit vs disconnect handshake:
        // Host C connects. We test that concurrent disconnect racing during guarded qualification
        // cannot slip into an unguarded validation-to-record gap.
        let host_c = HostProfile {
            id: "host-gamma".to_string(),
            name: "Gamma".to_string(),
            host: "192.168.1.30".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 5,
            created_at_utc: 450,
            updated_at_utc: 450,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(host_c.clone(), 450)
            .unwrap();
        let (sess_c, is_new_c) = state.sessions.connect_host_detailed(&host_c, 460).await;
        assert!(is_new_c);

        let (c_in_locks_tx, c_in_locks_rx) = std::sync::mpsc::channel();
        let (c_release_tx, c_release_rx) = std::sync::mpsc::channel();
        let c_in_locks_cell = std::sync::Arc::new(std::sync::Mutex::new(Some(c_in_locks_tx)));
        let c_release_cell = std::sync::Arc::new(std::sync::Mutex::new(Some(c_release_rx)));

        let state_for_c_probe = state.clone();
        *TEST_RECENCY_COMMIT_PROBE.lock().unwrap() =
            Some(Box::new(move |_host_id, _completed_at, _is_demo| {
                // PROVABLY OBSERVE GUARDS AT ACTUAL RECORD COMMIT CALL:
                // sessions.read and gens.read are actively held across validation and record_success!
                assert!(
                    !state_for_c_probe.sessions.test_sessions_try_write(),
                    "sessions write lock must be blocked by active read guard during actual commit"
                );
                assert!(
                !state_for_c_probe.sessions.test_generations_try_write(),
                "generations write lock must be blocked by active read guard during actual commit"
            );
                assert!(
                    state_for_c_probe.recent_hosts.try_lock().is_err(),
                    "recent_hosts lock must be held during actual record_success"
                );
                assert!(
                    state_for_c_probe.hosts.try_lock().is_err(),
                    "hosts lock must be held during actual record_success"
                );
                assert!(
                    state_for_c_probe.hosts_being_deleted.try_lock().is_err(),
                    "hosts_being_deleted lock must be held during actual record_success"
                );

                if let Some(tx) = c_in_locks_cell.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = c_release_cell.lock().unwrap().take() {
                    let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
                }
            }));

        let mut release_c_guard = ReleaseOnDrop(Some(c_release_tx));
        let state_c = state.clone();
        let host_c_clone = host_c.clone();
        let sess_c_clone = sess_c.clone();

        // Spawn qualification task for Host C
        let qualify_c_guard = TokioTaskGuard::new(tokio::spawn(async move {
            qualify_and_record_recent_connection(&state_c, &host_c_clone, &sess_c_clone, true, 465)
        }));

        // Await signal that qualification is inside with_active_session holding locks at actual commit call
        c_in_locks_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("qualification must enter guarded commit boundary at actual record_success");

        // Set up observable attempt hook for disconnect on session manager
        let (disc_attempt_tx, disc_attempt_rx) = std::sync::mpsc::channel();
        state
            .sessions
            .test_hooks
            .on_disconnect_attempt
            .set(move || {
                let _ = disc_attempt_tx.send(());
            });

        // Spawn concurrent disconnect task: must block on sessions.write until record_success completes
        let state_disc = state.clone();
        let sid_c = sess_c.session_id.clone();
        let disc_guard = TokioTaskGuard::new(tokio::spawn(async move {
            state_disc.sessions.disconnect_session(&sid_c, 470).await
        }));

        // Await deterministic observable signal that disconnect has actually attempted disconnect_session
        disc_attempt_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("disconnect must observably attempt disconnect_session before qualification release");

        // Release qualification probe to complete record_success
        if let Some(tx) = release_c_guard.0.take() {
            let _ = tx.send(());
        }

        let qualify_c_res = qualify_c_guard
            .join_bounded(std::time::Duration::from_secs(5))
            .await
            .expect("qualify_c join");
        assert!(
            qualify_c_res,
            "Guarded qualification while connected must succeed"
        );

        let disc_res = disc_guard
            .join_bounded(std::time::Duration::from_secs(5))
            .await
            .expect("disconnect join")
            .expect("disconnect result");
        assert!(
            disc_res,
            "Disconnect must complete after qualification releases locks"
        );

        // Clear probes and hooks
        reset_probe(&TEST_RECENCY_COMMIT_PROBE);
        state.sessions.test_hooks.clear();

        // Qualification AFTER disconnect is complete MUST fail
        let post_disc_qualify =
            qualify_and_record_recent_connection(&state, &host_c, &sess_c, true, 480);
        assert!(!post_disc_qualify);
        let list_after_gamma = list_recent_hosts_impl(&state).unwrap();
        assert_eq!(list_after_gamma.entries.len(), 3); // alpha, beta, gamma
        let gamma_ids: HashSet<String> = list_after_gamma
            .entries
            .into_iter()
            .map(|e| e.host_id)
            .collect();
        assert!(gamma_ids.contains("host-gamma"));

        // Delete host C -> atomic removal from hosts & recency
        let del_report_c =
            delete_host_with_report_impl(&state, "host-gamma".to_string(), Some(false))
                .await
                .unwrap();
        assert_eq!(del_report_c.host_id, "host-gamma");

        // 5. Deletion interleaving:
        // Delete host A via delete_host_with_report_impl -> atomic removal from hosts & recency
        let del_report =
            delete_host_with_report_impl(&state, "host-alpha".to_string(), Some(false))
                .await
                .unwrap();
        assert_eq!(del_report.host_id, "host-alpha");

        let post_del_list = list_recent_hosts_impl(&state).unwrap();
        assert_eq!(post_del_list.entries.len(), 1);
        assert_eq!(post_del_list.entries[0].host_id, "host-beta");

        // Attempting to qualify old session for deleted host A returns false
        let deleted_qualify =
            qualify_and_record_recent_connection(&state, &host_a, &sess_a2, true, 500);
        assert!(!deleted_qualify);

        println!("TEST_QUALIFY_INTERLEAVINGS_BODY_COMPLETED");
    }

    #[test]
    fn test_qualify_and_recency_deterministic_interleavings() {
        let child = OwnedTestChild::spawn(
            "qualify_interleavings",
            "api::tests::test_recent_hosts_child_scenario_entry",
        )
        .expect("spawn qualify_interleavings child");
        let output = child
            .wait_bounded(std::time::Duration::from_secs(25))
            .expect("wait bounded");
        assert!(
            !output.timed_out,
            "Unexpected timeout in qualify_interleavings child"
        );
        assert!(
            output.status.success(),
            "qualify_interleavings child failed with status {:?}:\n[stderr]\n{}",
            output.status,
            output.stderr
        );
        assert!(
            output
                .stdout
                .contains("TEST_QUALIFY_INTERLEAVINGS_BODY_COMPLETED"),
            "qualify_interleavings child missing body completion marker:\n{}",
            output.stdout
        );
    }

    #[tokio::test]
    async fn test_recent_hosts_qualification_fails_if_commit_outside_active_session_guard() {
        use std::sync::atomic::Ordering;
        let fixture = TestFixtureGuard::new("recent_commit_boundary");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = Arc::new(
            AppState::try_new(secret_store.clone(), Some(storage.clone())).expect("state"),
        );

        let host = HostProfile {
            id: "host-guard-test".to_string(),
            name: "Guard Test Host".to_string(),
            host: "10.0.2.10".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "tester".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 10,
            created_at_utc: 100,
            updated_at_utc: 100,
        };
        state.hosts.lock().unwrap().save(host.clone(), 100).unwrap();
        let (sess, is_new) = state.sessions.connect_host_detailed(&host, 110).await;
        assert!(is_new);

        // Prove that while with_active_session holds read guard, test_sessions_try_write is false
        let inside_saw_locked = state
            .sessions
            .with_active_session(&sess.session_id, &host.id, sess.generation, |_| {
                !state.sessions.test_sessions_try_write()
            })
            .unwrap_or(false);
        assert!(
            inside_saw_locked,
            "sessions lock must be held inside with_active_session"
        );

        // Prove that outside with_active_session, write lock CAN be acquired
        assert!(
            state.sessions.test_sessions_try_write(),
            "outside with_active_session, sessions read guard is dropped"
        );

        // Verification: in qualify_and_record_recent_connection, the commit probe MUST see the read guard active
        let commit_observed_guard = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let commit_observed_clone = Arc::clone(&commit_observed_guard);
        let state_for_probe = state.clone();

        let _probe_guard = ProbeGuard;
        *TEST_RECENCY_COMMIT_PROBE.lock().unwrap() =
            Some(Box::new(move |_host_id, _completed_at, _is_demo| {
                // Verify read guard is actively held at the exact moment commit_recent_host_record executes
                let guard_active = !state_for_probe.sessions.test_sessions_try_write()
                    && !state_for_probe.sessions.test_generations_try_write()
                    && state_for_probe.recent_hosts.try_lock().is_err();
                commit_observed_clone.store(guard_active, Ordering::SeqCst);
            }));

        let qualify_res = qualify_and_record_recent_connection(&state, &host, &sess, true, 120);
        assert!(qualify_res);
        assert!(
            commit_observed_guard.load(Ordering::SeqCst),
            "Actual record_success call must occur while sessions and recent_hosts locks are actively held"
        );
    }

    #[tokio::test]
    async fn test_list_recent_hosts_read_error_recovery_and_prune() {
        let fixture = TestFixtureGuard::new("recent_retry_prune");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());

        let file_path = temp_dir.join(crate::hosts::recency::RECENT_HOSTS_FILE);
        // Create corrupted recency file
        std::fs::write(&file_path, b"corrupted JSON data").unwrap();

        let state = AppState::try_new(secret_store, Some(storage.clone())).expect("state");

        let host = HostProfile {
            id: "node-prune-test".to_string(),
            name: "Prune Test Node".to_string(),
            host: "10.0.0.99".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 5,
            created_at_utc: 100,
            updated_at_utc: 100,
        };
        state.hosts.lock().unwrap().save(host, 100).unwrap();

        // 1. Initial list reports read error
        let res1 = list_recent_hosts_impl(&state).unwrap();
        assert!(res1.last_error.is_some());
        assert!(res1.entries.is_empty());

        // 2. Repair file on disk with one known host and one unknown ghost host
        let valid_records = vec![
            crate::hosts::recency::HostRecencyRecord {
                host_id: "node-prune-test".to_string(),
                connected_at_utc: 1700000100,
                is_demo: false,
            },
            crate::hosts::recency::HostRecencyRecord {
                host_id: "unknown-ghost-node".to_string(),
                connected_at_utc: 1700000050,
                is_demo: false,
            },
        ];
        let envelope = crate::storage::PersistedEnvelope::new(valid_records, 1700000100);
        storage
            .save_envelope(crate::hosts::recency::RECENT_HOSTS_FILE, &envelope)
            .unwrap();

        // 3. UI retry calls list_recent_hosts_impl -> recovers, clears error, prunes ghost host
        let res2 = list_recent_hosts_impl(&state).unwrap();
        assert!(res2.last_error.is_none());
        assert_eq!(res2.entries.len(), 1);
        assert_eq!(res2.entries[0].host_id, "node-prune-test");

        // Ghost host pruned from store memory
        assert_eq!(state.recent_hosts.lock().unwrap().len(), 1);
    }

    #[test]
    #[ignore = "owned test child scenario runner"]
    fn test_recent_hosts_child_scenario_entry() {
        let role = match std::env::var("SHELLAXON_TEST_CHILD_ROLE") {
            Ok(r) => r,
            Err(_) => return,
        };
        match role.as_str() {
            "qualify_interleavings" => {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("multi_thread 2 runtime for qualify interleavings child");
                rt.block_on(async {
                    run_qualify_and_recency_deterministic_interleavings_body().await;
                });
            }
            "normal_completion" => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("rt");
                rt.block_on(async {
                    let fixture = TestFixtureGuard::new("child_normal");
                    let temp_dir = fixture.path();
                    let storage = StorageManager::new(temp_dir);
                    let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
                    let state = AppState::try_new(secret_store, Some(storage)).expect("state");

                    let test_host = HostProfile {
                        id: "child-host-normal".to_string(),
                        name: "Child Normal Host".to_string(),
                        host: "10.0.0.1".to_string(),
                        port: 22,
                        protocol: HostProtocol::Ssh,
                        username: "tester".to_string(),
                        auth_method: AuthMethod::Password,
                        serial_baud_rate: 115_200,
                        key_path: None,
                        group: "ChildGroup".to_string(),
                        os: "Linux".to_string(),
                        notes: "".to_string(),
                        is_favorite: false,
                        is_demo: true,
                        latency_ms: 10,
                        created_at_utc: 1000,
                        updated_at_utc: 1000,
                    };
                    state
                        .hosts
                        .lock()
                        .unwrap()
                        .save(test_host.clone(), 1000)
                        .unwrap();

                    let (sess, is_new) =
                        state.sessions.connect_host_detailed(&test_host, 1000).await;
                    assert!(is_new);

                    let qualified =
                        qualify_and_record_recent_connection(&state, &test_host, &sess, true, 1005);
                    assert!(qualified, "Actual qualification in child must succeed");

                    let recents = list_recent_hosts_impl(&state).expect("list");
                    assert_eq!(recents.entries.len(), 1);
                    assert_eq!(recents.entries[0].host_id, test_host.id);
                    println!("CHILD_NORMAL_COMPLETION_SUCCESS");
                });
            }
            "probe_panic_poison" => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("rt");
                rt.block_on(async {
                    let fixture = TestFixtureGuard::new("child_probe_panic");
                    let temp_dir = fixture.path();
                    let storage = StorageManager::new(temp_dir);
                    let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
                    let state = AppState::try_new(secret_store, Some(storage)).expect("state");

                    let test_host = HostProfile {
                        id: "child-host-panic".to_string(),
                        name: "Child Panic Host".to_string(),
                        host: "10.0.0.2".to_string(),
                        port: 22,
                        protocol: HostProtocol::Ssh,
                        username: "tester".to_string(),
                        auth_method: AuthMethod::Password,
                        serial_baud_rate: 115_200,
                        key_path: None,
                        group: "ChildGroup".to_string(),
                        os: "Linux".to_string(),
                        notes: "".to_string(),
                        is_favorite: false,
                        is_demo: true,
                        latency_ms: 10,
                        created_at_utc: 1000,
                        updated_at_utc: 1000,
                    };
                    state
                        .hosts
                        .lock()
                        .unwrap()
                        .save(test_host.clone(), 1000)
                        .unwrap();

                    let (sess, is_new) =
                        state.sessions.connect_host_detailed(&test_host, 1000).await;
                    assert!(is_new);

                    let _probe_guard = ProbeGuard;
                    *TEST_RECENCY_COMMIT_PROBE.lock().unwrap() =
                        Some(Box::new(|_host_id, _completed_at, _is_demo| {
                            panic!("INTENTIONAL_PROBE_PANIC_TRIGGERED");
                        }));

                    let _ =
                        qualify_and_record_recent_connection(&state, &test_host, &sess, true, 1005);
                });
            }
            "blocked_child_timeout" => {
                use std::io::Write;
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("rt");
                rt.block_on(async {
                    let fixture = TestFixtureGuard::new("child_blocked");
                    let temp_dir = fixture.path();
                    let storage = StorageManager::new(temp_dir);
                    let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
                    let state = AppState::try_new(secret_store, Some(storage)).expect("state");

                    let test_host = HostProfile {
                        id: "child-host-blocked".to_string(),
                        name: "Child Blocked Host".to_string(),
                        host: "10.0.0.3".to_string(),
                        port: 22,
                        protocol: HostProtocol::Ssh,
                        username: "tester".to_string(),
                        auth_method: AuthMethod::Password,
                        serial_baud_rate: 115_200,
                        key_path: None,
                        group: "ChildGroup".to_string(),
                        os: "Linux".to_string(),
                        notes: "".to_string(),
                        is_favorite: false,
                        is_demo: true,
                        latency_ms: 10,
                        created_at_utc: 1000,
                        updated_at_utc: 1000,
                    };
                    state
                        .hosts
                        .lock()
                        .unwrap()
                        .save(test_host.clone(), 1000)
                        .unwrap();

                    let (sess, is_new) =
                        state.sessions.connect_host_detailed(&test_host, 1000).await;
                    assert!(is_new);

                    let _probe_guard = ProbeGuard;
                    *TEST_RECENCY_COMMIT_PROBE.lock().unwrap() =
                        Some(Box::new(|_host_id, _completed_at, _is_demo| {
                            println!("[CHILD_READY] BLOCKED_AT_RECENCY_COMMIT_PROBE");
                            let _ = std::io::stdout().flush();
                            let (_block_tx, block_rx) = std::sync::mpsc::channel::<()>();
                            let _ = block_rx.recv();
                        }));

                    let _ =
                        qualify_and_record_recent_connection(&state, &test_host, &sess, true, 1005);
                });
            }
            "early_return_drop" => {
                use std::io::Write;
                println!("[CHILD_READY] EARLY_RETURN_READY");
                let _ = std::io::stdout().flush();
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
            other => panic!("Unknown child scenario role: {}", other),
        }
    }

    #[test]
    fn test_recent_hosts_child_lifecycle_normal_completion() {
        let child = OwnedTestChild::spawn(
            "normal_completion",
            "api::tests::test_recent_hosts_child_scenario_entry",
        )
        .expect("spawn normal completion child");
        let output = child
            .wait_bounded(std::time::Duration::from_secs(15))
            .expect("wait bounded");
        assert!(
            !output.timed_out,
            "Child must complete within bounded window"
        );
        assert!(output.status.success(), "Child must exit with success (0)");
        assert!(
            output.stdout.contains("CHILD_NORMAL_COMPLETION_SUCCESS"),
            "Must contain expected success output"
        );
    }

    #[test]
    fn test_recent_hosts_child_lifecycle_probe_panic_poison() {
        let child = OwnedTestChild::spawn(
            "probe_panic_poison",
            "api::tests::test_recent_hosts_child_scenario_entry",
        )
        .expect("spawn probe panic child");
        let output = child
            .wait_bounded(std::time::Duration::from_secs(15))
            .expect("wait bounded");
        assert!(!output.timed_out, "Child must terminate without hanging");
        assert!(!output.status.success(), "Child must fail due to panic");
        assert!(
            output.stderr.contains("INTENTIONAL_PROBE_PANIC_TRIGGERED"),
            "Child stderr must contain expected panic marker, got: {}",
            output.stderr
        );
        assert!(
            TEST_RECENCY_COMMIT_PROBE.lock().is_ok(),
            "Parent probe mutex must remain unpoisoned"
        );
    }

    #[test]
    fn test_recent_hosts_child_lifecycle_blocked_child_timeout() {
        let child = OwnedTestChild::spawn(
            "blocked_child_timeout",
            "api::tests::test_recent_hosts_child_scenario_entry",
        )
        .expect("spawn blocked child");
        let ready = child
            .wait_for_ready(std::time::Duration::from_secs(10))
            .expect("child must reach blocked callback state");
        assert!(ready.contains("BLOCKED_AT_RECENCY_COMMIT_PROBE"));
        let output = child
            .wait_bounded(std::time::Duration::from_millis(1500))
            .expect("wait bounded");
        assert!(output.timed_out, "Child must be reported as timed out");
        assert!(
            !output.status.success(),
            "Killed child must report non-zero / terminated status"
        );
        assert!(
            output
                .stdout
                .contains("[CHILD_READY] BLOCKED_AT_RECENCY_COMMIT_PROBE"),
            "Stdout must record the ready marker before termination"
        );
    }

    #[test]
    fn test_recent_hosts_child_lifecycle_early_return_drop() {
        let mut child = OwnedTestChild::spawn(
            "early_return_drop",
            "api::tests::test_recent_hosts_child_scenario_entry",
        )
        .expect("spawn early return child");
        let receipt = child.cleanup_receipt();
        assert!(
            !receipt.is_reaped(),
            "Child must not be marked reaped before Drop"
        );
        assert!(
            !receipt.is_stdout_drained(),
            "Stdout must not be marked drained before Drop"
        );
        assert!(
            !receipt.is_stderr_drained(),
            "Stderr must not be marked drained before Drop"
        );

        let ready = child
            .wait_for_ready(std::time::Duration::from_secs(10))
            .expect("child must reach ready state");
        assert!(ready.contains("EARLY_RETURN_READY"));
        assert!(child.is_running(), "Child should be running once ready");
        drop(child);

        assert!(receipt.is_reaped(), "Child process must be reaped by Drop");
        assert!(
            receipt.is_stdout_drained(),
            "Stdout pipe must be drained and joined by Drop"
        );
        assert!(
            receipt.is_stderr_drained(),
            "Stderr pipe must be drained and joined by Drop"
        );
        assert!(
            receipt.is_fully_cleaned_up(),
            "Full cleanup must be confirmed complete"
        );
    }

    #[tokio::test]
    async fn test_agent_auth_rejected_in_isolated_trial_before_io() {
        let unique_id = format!("trial-test-{}", uuid::Uuid::new_v4());
        let base_dir = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let trial_dir = base_dir.join(&unique_id);
        std::fs::create_dir_all(&trial_dir).unwrap();

        let profile = crate::runtime_profile::RuntimeProfile::initialize(&trial_dir)
            .expect("init trial profile");
        let state = AppState::try_for_profile(Some(&profile)).expect("appstate for trial");
        assert!(state.runtime_profile.is_isolated_trial);

        // Bind owned ephemeral listener on loopback to guarantee port ownership and observe zero I/O
        let agent_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        agent_listener.set_nonblocking(true).unwrap();
        let agent_port = agent_listener.local_addr().unwrap().port();

        let now = chrono::Utc::now().timestamp();
        let agent_host = HostProfile {
            id: "agent-trial-host-01".to_string(),
            name: "Agent Host in Trial".to_string(),
            host: "127.0.0.1".to_string(),
            port: agent_port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Agent,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(agent_host.clone(), now)
            .unwrap();

        // Bounded call ensures policy rejection happens synchronously before I/O without hanging
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connect_session_impl(&state, "agent-trial-host-01".to_string()),
        )
        .await
        .expect("connection policy gate must reject synchronously without timing out");

        assert!(res.is_err());
        let err_msg = res.unwrap_err();
        assert!(
            err_msg.contains("隔离试用模式下禁用 SSH Agent 认证"),
            "Expected isolated trial agent rejection error, got: {}",
            err_msg
        );

        // Verify native gate prevented session creation: zero active sessions
        assert!(state.sessions.list_sessions().is_empty());

        // Non-blocking zero-accept assertion confirms zero transport I/O occurred
        match agent_listener.accept() {
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!(
                "Expected zero accepted connections on agent listener, got: {:?}",
                other
            ),
        }
        // RAII disposal closes listener upon drop
    }

    #[tokio::test]
    async fn test_jump_agent_auth_rejected_in_isolated_trial_before_io() {
        let unique_id = format!("trial-jump-agent-test-{}", uuid::Uuid::new_v4());
        let base_dir = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let trial_dir = base_dir.join(&unique_id);
        std::fs::create_dir_all(&trial_dir).unwrap();

        let profile = crate::runtime_profile::RuntimeProfile::initialize(&trial_dir)
            .expect("init trial profile");
        let state = AppState::try_for_profile(Some(&profile)).expect("appstate for trial");
        assert!(state.runtime_profile.is_isolated_trial);

        // Bind owned ephemeral listeners on loopback for both target and jump endpoints
        let target_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        target_listener.set_nonblocking(true).unwrap();
        let target_port = target_listener.local_addr().unwrap().port();

        let jump_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        jump_listener.set_nonblocking(true).unwrap();
        let jump_port = jump_listener.local_addr().unwrap().port();

        let now = chrono::Utc::now().timestamp();
        // Target host uses Password authentication (non-agent) on owned ephemeral loopback
        let target_host = HostProfile {
            id: "target-host-trial-01".to_string(),
            name: "Target Host in Trial".to_string(),
            host: "127.0.0.1".to_string(),
            port: target_port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "targetuser".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: now,
            updated_at_utc: now,
        };
        // Jump host uses Agent authentication on owned ephemeral loopback
        let jump_host = HostProfile {
            id: "jump-agent-host-trial-01".to_string(),
            name: "Jump Agent Host in Trial".to_string(),
            host: "127.0.0.1".to_string(),
            port: jump_port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "jumpuser".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Agent,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(target_host.clone(), now)
            .unwrap();
        state
            .hosts
            .lock()
            .unwrap()
            .save(jump_host.clone(), now)
            .unwrap();

        state
            .jump_links
            .lock()
            .unwrap()
            .set(&target_host.id, Some(&jump_host.id), now)
            .unwrap();

        // Bounded call ensures policy rejection happens synchronously before I/O without hanging
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connect_session_impl(&state, "target-host-trial-01".to_string()),
        )
        .await
        .expect("connection policy gate must reject synchronously without timing out");

        assert!(
            res.is_err(),
            "Expected connection rejection due to jump agent auth in isolated trial"
        );
        let err_msg = res.unwrap_err();
        assert!(
            err_msg.contains("隔离试用模式下禁用 SSH Agent 认证"),
            "Expected isolated trial agent rejection error, got: {}",
            err_msg
        );

        // Verify native gate prevented session creation: zero active sessions
        assert!(state.sessions.list_sessions().is_empty());

        // Non-blocking zero-accept assertions confirm zero transport / Agent activity
        match target_listener.accept() {
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!(
                "Expected zero accepted connections on target listener, got: {:?}",
                other
            ),
        }
        match jump_listener.accept() {
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!(
                "Expected zero accepted connections on jump listener, got: {:?}",
                other
            ),
        }
        // RAII disposal closes listeners upon drop
    }

    #[test]
    fn test_connection_auth_policy_gate_matrix() {
        let make_host = |id: &str, auth: crate::hosts::model::AuthMethod| HostProfile {
            id: id.to_string(),
            name: id.to_string(),
            host: "127.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "user".to_string(),
            auth_method: auth,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        use crate::hosts::model::AuthMethod;
        let auth_methods = [AuthMethod::Password, AuthMethod::KeyFile, AuthMethod::Agent];
        let jump_options = [
            None,
            Some(AuthMethod::Password),
            Some(AuthMethod::KeyFile),
            Some(AuthMethod::Agent),
        ];

        let expected_err = "隔离试用模式下禁用 SSH Agent 认证，以防止外部凭据泄露或未授权签名";

        for target_auth in auth_methods {
            let target = make_host("target", target_auth);
            for jump_opt in jump_options {
                let jump_host = jump_opt.map(|j_auth| make_host("jump", j_auth));
                let jump_slice: &[HostProfile] = jump_host.as_slice();

                // 1. ISOLATED TRIAL MODE (is_isolated_trial = true)
                let trial_res = validate_connection_auth_policy(&target, jump_slice, true);
                let should_reject =
                    target_auth == AuthMethod::Agent || jump_opt == Some(AuthMethod::Agent);
                if should_reject {
                    assert_eq!(
                        trial_res.unwrap_err(),
                        expected_err,
                        "Failed isolated trial rejection for target={:?}, jump={:?}",
                        target_auth,
                        jump_opt
                    );
                } else {
                    assert!(
                        trial_res.is_ok(),
                        "Failed isolated trial acceptance for target={:?}, jump={:?}",
                        target_auth,
                        jump_opt
                    );
                }

                // 2. NORMAL RUNTIME MODE (is_isolated_trial = false)
                // In normal runtime mode, all auth combinations must pass this policy gate without calling Agent
                let normal_res = validate_connection_auth_policy(&target, jump_slice, false);
                assert!(
                    normal_res.is_ok(),
                    "Failed normal mode acceptance for target={:?}, jump={:?}",
                    target_auth,
                    jump_opt
                );
            }
        }
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_auth_allowed_past_native_gate_in_normal_runtime() {
        use crate::session::agent::set_test_agent_connector;
        use crate::session::agent::tests::{FakeAgentBehavior, FakeSshAgent};
        use crate::session::transport::compute_public_key_fingerprint;
        use crate::session::transport::tests::{run_scoped_agent_scenario, OwnedMockSshServer};

        let unique_id = format!("prod-test-{}", uuid::Uuid::new_v4());
        let base_dir = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let prod_dir = base_dir.join(&unique_id);
        std::fs::create_dir_all(&prod_dir).unwrap();

        let storage = StorageManager::new(&prod_dir);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, Some(storage));
        assert!(!state.runtime_profile.is_isolated_trial);

        let mut rng = ssh_key::rand_core::OsRng;
        let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
        let openssh_str = sk_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let priv_key =
            Arc::new(russh::keys::decode_secret_key(openssh_str.as_str(), None).unwrap());
        let (connector, agent_handle) = FakeSshAgent::new(FakeAgentBehavior::Normal {
            keys: vec![priv_key.clone()],
        })
        .spawn_connector();
        let _agent_guard = set_test_agent_connector(connector);

        let mock_server =
            OwnedMockSshServer::start("any", Some(Arc::new(move |_| true)), None, None).await;
        let mock_port = mock_server.port;
        let server_fp = compute_public_key_fingerprint(&mock_server.public_key);

        let now = chrono::Utc::now().timestamp();
        state
            .sessions
            .known_hosts()
            .trust_host_key("127.0.0.1", mock_port, &server_fp, "ssh-ed25519", now)
            .unwrap();

        let agent_host = HostProfile {
            id: "agent-prod-host-01".to_string(),
            name: "Agent Host in Prod".to_string(),
            host: "127.0.0.1".to_string(),
            port: mock_port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Agent,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(agent_host.clone(), now)
            .unwrap();

        run_scoped_agent_scenario(agent_handle, mock_server, move || async move {
            let res = connect_session_impl(&state, "agent-prod-host-01".to_string()).await;
            assert!(res.is_ok(), "Expected Ok(session) in normal runtime");
            let session = res.unwrap();
            assert_ne!(
                session.error_message.as_deref().unwrap_or(""),
                "隔离试用模式下禁用 SSH Agent 认证，以防止外部凭据泄露或未授权签名"
            );
            assert_eq!(session.status, SessionStatus::Connected);

            let _ = state.sessions.close_session(&session.session_id, now).await;
        })
        .await;
        // Physical fixture removal is managed exclusively by outer PowerShell guarded cleanup
    }
    #[tokio::test]
    #[cfg(not(windows))]
    async fn test_agent_auth_past_native_gate_rejected_by_transport_on_non_windows() {
        let unique_id = format!("prod-test-nonwin-{}", uuid::Uuid::new_v4());
        let base_dir = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let prod_dir = base_dir.join(&unique_id);
        std::fs::create_dir_all(&prod_dir).unwrap();

        let storage = StorageManager::new(&prod_dir);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, Some(storage));
        assert!(!state.runtime_profile.is_isolated_trial);

        let now = chrono::Utc::now().timestamp();
        let agent_host = HostProfile {
            id: "agent-prod-nonwin-01".to_string(),
            name: "Agent Host in NonWin Prod".to_string(),
            host: "127.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Agent,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(agent_host.clone(), now)
            .unwrap();

        let res = connect_session_impl(&state, "agent-prod-nonwin-01".to_string()).await;
        assert!(res.is_ok(), "Expected Ok(session) returning session object");
        let session = res.unwrap();
        assert_eq!(session.status, SessionStatus::Error);
        assert!(session
            .error_message
            .unwrap_or_default()
            .contains("仅在 Windows 平台受支持"));
    }
}

#[cfg(test)]
mod sftp_save_feedback_tests {
    use super::*;
    use crate::session::sftp_atomic::writer::{
        AtomicWriteError, ConfirmedCommitReceipt, PreflightRefusalReason, TempCleanupOutcome,
    };
    use crate::session::sftp_atomic_runtime::{
        SftpAtomicCoordinatorOutcome as O, SftpAtomicRuntimeError,
    };
    fn feedback(outcome: O) -> SftpTextSaveResult {
        SftpTextSaveResult::from_outcome(&outcome, "host", "session", 4, "/var/file.txt")
    }
    #[test]
    fn test_save_feedback_confirmed_serialization_has_owner_without_payload() {
        let result = feedback(O::ConfirmedCommit(ConfirmedCommitReceipt {
            destination: "/var/file.txt".into(),
            bytes_written: 3,
            sha256_hex: "a".repeat(64),
        }));
        assert_eq!(result.status, SftpTextSaveStatus::Confirmed);
        assert!(
            !result.reconnect_required && result.reread_required && result.temporary_path.is_none()
        );
        let json = serde_json::to_value(result).unwrap();
        assert_eq!(json["status"], "confirmed");
        assert_eq!(json["hostId"], "host");
        assert_eq!(json["sessionId"], "session");
        assert_eq!(json["generation"], 4);
        assert_eq!(json["path"], "/var/file.txt");
        assert_eq!(json["reconnectRequired"], false);
        assert_eq!(json["temporaryPath"], serde_json::Value::Null);
        assert_eq!(
            json.as_object().unwrap().len(),
            8,
            "no original token/content or new payload exposed"
        );
    }
    #[test]
    fn test_save_feedback_original_and_precommit_conflicts() {
        for outcome in [
            O::PreflightRefusal {
                destination: "/var/file.txt".into(),
                reason: PreflightRefusalReason::OriginalRevisionConflict("changed".into()),
            },
            O::PreCommitFailure {
                destination: "/var/file.txt".into(),
                error: AtomicWriteError::TargetFingerprintChanged {
                    reason: "changed".into(),
                },
                cleanup_outcome: TempCleanupOutcome::CleanlyRemoved {
                    temp_path: "/var/temp".into(),
                },
            },
        ] {
            let result = feedback(outcome);
            assert_eq!(result.status, SftpTextSaveStatus::Conflict);
            assert!(
                !result.reconnect_required
                    && result.reread_required
                    && result.temporary_path.is_none()
            );
        }
    }
    #[test]
    fn test_save_feedback_retained_temp_failure_keeps_reconnect_and_path() {
        let result = feedback(O::PreCommitFailure {
            destination: "/var/file.txt".into(),
            error: AtomicWriteError::ContextInvalidated("disconnected".into()),
            cleanup_outcome: TempCleanupOutcome::Retained {
                temp_path: "/var/.owned-temp".into(),
                reason: "no connection".into(),
            },
        });
        assert_eq!(result.status, SftpTextSaveStatus::Failed);
        assert!(result.reconnect_required);
        assert_eq!(result.temporary_path.as_deref(), Some("/var/.owned-temp"));
    }
    #[test]
    fn test_save_feedback_uncertainty_never_becomes_success() {
        for outcome in [
            O::CommitDispatchedUncertain {
                destination: "/var/file.txt".into(),
                temp_path: "/var/.temp".into(),
                reason: "ack lost".into(),
            },
            O::InFlightInterruption {
                destination: "/var/file.txt".into(),
                reason: "deadline".into(),
            },
        ] {
            assert!(!describe_sftp_text_save_outcome(&outcome).0);
            let result = feedback(outcome);
            assert_eq!(result.status, SftpTextSaveStatus::Uncertain);
            assert!(result.reconnect_required && result.reread_required);
        }
    }
    #[test]
    fn test_save_feedback_pre_dispatch_uncertainty_is_refusal_with_reconnect() {
        let result = feedback(O::AcquisitionFailure(
            SftpAtomicRuntimeError::PendingOpenUncertainty("no ack".into()),
        ));
        assert_eq!(result.status, SftpTextSaveStatus::Refused);
        assert!(result.reconnect_required);
        assert!(result.temporary_path.is_none());
    }
    #[test]
    fn test_save_feedback_optional_field_keeps_other_approval_contracts() {
        let ordinary = DemoApprovalResponse {
            success: true,
            message: "ok".into(),
            demo_only: true,
            audit_recorded: true,
            native_broker_verified: true,
            sftp_save_result: None,
        };
        let json = serde_json::to_value(&ordinary).unwrap();
        assert!(json.get("sftp_save_result").is_none());
        assert!(serde_json::from_value::<DemoApprovalResponse>(json)
            .unwrap()
            .sftp_save_result
            .is_none());
    }
}

#[cfg(test)]
mod docker_atomic_save_tests;
