//! Diagnostic assistant engine and conversation persistence.
//!
//! Enforces:
//! 1. Non-demo production conversations must invoke real AI providers. Substring-based
//!    hardcoded production replies and proposal cards are completely removed.
//! 2. Explicit demo mode retains deterministic demo replies ONLY when clearly flagged
//!    and visibly labelled with `[演示模式]`.
//! 3. Provider errors never fall back to demo simulation replies.
//! 4. Persists only the final bounded/redacted user and assistant messages. Never persists
//!    API keys, request headers, raw unredacted context, or transport errors.

use super::model::{AiChatMessage, AiChatRequest, ChecklistItem, ProposedOperationCard};
use crate::assistant::providers::ProviderDispatcher;
use crate::security::broker::{generate_os_random_id, SecurityBroker};
use crate::security::capability::{Capability, ServiceAction};
use crate::security::ids::{HostId, ProposalId, SessionId};
use crate::security::proposal::{OperationProposal, ProposalOrigin};
use crate::security::redaction::{redact_and_limit_context, DEFAULT_MAX_TOTAL_BYTES};
use crate::storage::StorageManager;

pub struct DiagnosticEngine {
    /// Host-scoped conversation history. Replaces the former flat message list,
    /// which could not keep two hosts apart.
    conversations: crate::assistant::conversations::ConversationStore,
}

impl Default for DiagnosticEngine {
    fn default() -> Self {
        Self::new(None)
    }
}

impl DiagnosticEngine {
    /// Creates an engine holding only the user's own persisted conversations.
    ///
    /// No fixture conversation is seeded. A real workspace must open with an empty
    /// assistant history, never a pre-written diagnosis of a host that does not
    /// exist.
    pub fn new(storage: Option<StorageManager>) -> Self {
        Self {
            conversations: crate::assistant::conversations::ConversationStore::new(storage),
        }
    }

    /// Creates an engine pre-populated with the demo conversation fixture.
    ///
    /// Only for tests and for an explicitly requested demo session. Never call
    /// this on the normal application startup path.
    pub fn new_with_demo_fixtures(storage: Option<StorageManager>) -> Self {
        let mut engine = Self::new(storage);
        if engine.conversations.conversation_count() == 0 {
            engine.load_default_fixtures();
        }
        engine
    }

    pub fn conversations(&self) -> &crate::assistant::conversations::ConversationStore {
        &self.conversations
    }

    pub fn conversations_mut(&mut self) -> &mut crate::assistant::conversations::ConversationStore {
        &mut self.conversations
    }

    fn load_default_fixtures(&mut self) {
        let now = 1700000000;
        let summary = self.conversations.create(crate::api::DEMO_HOST_ID, now);
        let conversation_id = summary.id;

        let _ = self.conversations.record_exchange(
            Some(&conversation_id),
            crate::api::DEMO_HOST_ID,
            "帮我排查这台服务器的 502 错误",
            "[演示模式] 已定位: 上游应用未启动\nnginx 正常运行, 但 app 服务处于 inactive, 3000 端口连接失败。",
            Some(vec![
                ChecklistItem { text: "读取服务状态与错误日志".to_string(), completed: true },
                ChecklistItem { text: "关联上游端口与应用服务".to_string(), completed: true },
                ChecklistItem { text: "等待确认修复".to_string(), completed: false },
            ]),
            Some(vec![
                "nginx -> active".to_string(),
                "app -> inactive".to_string(),
                "connect() failed to upstream: 127.0.0.1:3000".to_string(),
            ]),
            None,
            now,
        );
    }

    /// Records completed user and assistant messages into persistent conversation history.
    ///
    /// `conversation_id` must belong to `host_id`; an unknown or missing id creates
    /// a new conversation for that host rather than writing into someone else's.
    #[allow(clippy::too_many_arguments)]
    pub fn record_exchange(
        &mut self,
        conversation_id: Option<&str>,
        host_id: &str,
        user_prompt: &str,
        assistant_content: &str,
        checklist: Option<Vec<ChecklistItem>>,
        evidence: Option<Vec<String>>,
        proposed_operation: Option<ProposedOperationCard>,
        now_utc: i64,
    ) -> Result<AiChatMessage, String> {
        // Redact the user prompt before it is persisted, so a pasted secret never
        // reaches disk.
        let clean_prompt = ProviderDispatcher::sanitize_prompt(user_prompt);
        let clean_reply = crate::security::redaction::redact_model_text(assistant_content, None);

        self.conversations.record_exchange(
            conversation_id,
            host_id,
            &clean_prompt,
            &clean_reply,
            checklist,
            evidence,
            proposed_operation,
            now_utc,
        )
    }

    /// Processes explicit demo requests with visibly labelled deterministic responses.
    pub fn process_demo_prompt(
        &mut self,
        broker: &mut SecurityBroker,
        req: AiChatRequest,
        now_utc: i64,
    ) -> Result<AiChatMessage, String> {
        let raw_prompt = req.prompt.trim();
        if raw_prompt.is_empty() {
            return Err("提问内容不能为空".to_string());
        }
        if raw_prompt.len() > 4096 {
            return Err("提问内容不能超过 4096 个字符".to_string());
        }

        // Bind the exchange to the conversation and host the caller asked for.
        // An empty host id means the host-less conversation mode.
        let conversation_id = req.conversation_id.clone();

        let prompt = ProviderDispatcher::sanitize_prompt(raw_prompt);

        // Redact custom context
        let mut total_context_bytes = 0;
        let mut context_evidence = Vec::new();

        for snippet in &req.custom_context {
            let res =
                redact_and_limit_context(snippet.filename.as_deref(), &snippet.content, 32768, 200);
            total_context_bytes += res.clean_byte_size;
            if total_context_bytes > DEFAULT_MAX_TOTAL_BYTES {
                return Err("上下文总大小超过安全上限 (128 KB)".to_string());
            }
            if !res.file_excluded && !res.clean_text.is_empty() {
                context_evidence.push(format!("{}: {}", snippet.title, res.clean_text));
            }
        }

        // A demo request that names no host or session is malformed. Inventing a
        // fixture host here would attribute a proposal to infrastructure that does
        // not exist, so the ids are left empty and `OperationProposal::new` rejects
        // them (it fails closed on empty identifiers).
        let host_id = req.host_id.clone().unwrap_or_default();
        let session_id = req.session_id.clone().unwrap_or_default();

        let lower = prompt.to_lowercase();
        let (reply_content, checklist, evidence, proposed_op) = if lower.contains("502")
            || lower.contains("启动")
            || lower.contains("start app")
            || lower.contains("应用")
        {
            let cap = Capability::ServiceControl {
                service_name: "app".to_string(),
                action: ServiceAction::Start,
            };
            let summary = "启动上游应用服务以解决 502 端口不可达问题".to_string();

            let prop_id_str = generate_os_random_id("prop-diag").map_err(|e| e.to_string())?;
            let prop_id = ProposalId::new(prop_id_str);

            const AUTHORITATIVE_DEMO_GENERATION: u64 = 1;

            let proposal = OperationProposal::new(
                prop_id.clone(),
                ProposalOrigin::AiSuggestion {
                    model_id: "deepseek-v3".to_string(),
                    diagnostic_reason: "诊断结论: 上游 3000 端口服务 inactive 导致 502 错误"
                        .to_string(),
                },
                HostId::new(&host_id),
                SessionId::new(&session_id),
                AUTHORITATIVE_DEMO_GENERATION,
                broker.policy().revision,
                cap.clone(),
                summary.clone(),
                now_utc,
                now_utc + broker.policy().max_proposal_validity_secs,
            )
            .map_err(|e| e.to_string())?;

            broker
                .store_pending_proposal(proposal.clone())
                .map_err(|e| e.to_string())?;
            let eval = broker.evaluate_proposal(&proposal);

            let card = ProposedOperationCard {
                proposal_id: proposal.id.to_string(),
                digest: proposal.digest.to_string(),
                host_id: host_id.clone(),
                capability: cap.display_name().to_string(),
                command: proposal.exact_command.clone(),
                summary,
                risk: eval.risk_level.as_str().to_string(),
                requires_confirmation: eval.requires_user_confirmation,
                expires_at_utc: proposal.expires_at_utc,
            };

            (
                "[演示模式] 排障分析: 根据上下文与端口探测结果，nginx 正常运行，但上游 3000 端口无法建立连接，app 服务处于停止状态。\n已为您生成受控操作建议，请点击「安全审查」人工核对命令。".to_string(),
                Some(vec![
                    ChecklistItem { text: "检测上游端口监听状态".to_string(), completed: true },
                    ChecklistItem { text: "审查 systemctl start app 操作".to_string(), completed: false },
                    ChecklistItem { text: "复检健康检查端点 /api/health".to_string(), completed: false },
                ]),
                Some(vec![
                    format!("目标主机: {}", host_id),
                    "nginx 错误: connect() failed to upstream: 127.0.0.1:3000".to_string(),
                    "app.service: inactive (dead)".to_string(),
                ]),
                Some(card),
            )
        } else if lower.contains("重启") || lower.contains("restart") {
            let service = if lower.contains("nginx") {
                "nginx"
            } else {
                "app"
            };
            let cap = Capability::ServiceControl {
                service_name: service.to_string(),
                action: ServiceAction::Restart,
            };
            let summary = format!("重启服务 {}", service);

            let prop_id_str = generate_os_random_id("prop-diag").map_err(|e| e.to_string())?;
            let prop_id = ProposalId::new(prop_id_str);
            const AUTHORITATIVE_DEMO_GENERATION: u64 = 1;

            let proposal = OperationProposal::new(
                prop_id.clone(),
                ProposalOrigin::AiSuggestion {
                    model_id: "deepseek-v3".to_string(),
                    diagnostic_reason: format!("诊断建议: 重启服务 {}", service),
                },
                HostId::new(&host_id),
                SessionId::new(&session_id),
                AUTHORITATIVE_DEMO_GENERATION,
                broker.policy().revision,
                cap.clone(),
                summary.clone(),
                now_utc,
                now_utc + broker.policy().max_proposal_validity_secs,
            )
            .map_err(|e| e.to_string())?;

            broker
                .store_pending_proposal(proposal.clone())
                .map_err(|e| e.to_string())?;
            let eval = broker.evaluate_proposal(&proposal);

            let card = ProposedOperationCard {
                proposal_id: proposal.id.to_string(),
                digest: proposal.digest.to_string(),
                host_id: host_id.clone(),
                capability: cap.display_name().to_string(),
                command: proposal.exact_command.clone(),
                summary,
                risk: eval.risk_level.as_str().to_string(),
                requires_confirmation: eval.requires_user_confirmation,
                expires_at_utc: proposal.expires_at_utc,
            };

            (
                format!(
                    "[演示模式] 已生成重启服务「{}」的安全操作提案，需人工确认后方可执行。",
                    service
                ),
                Some(vec![
                    ChecklistItem {
                        text: format!("准备重启 {}", service),
                        completed: true,
                    },
                    ChecklistItem {
                        text: "等待人工安全审查核准".to_string(),
                        completed: false,
                    },
                ]),
                Some(vec![format!("目标服务: {}", service)]),
                Some(card),
            )
        } else if lower.contains("日志") || lower.contains("log") {
            let log_path = "/var/log/nginx/error.log";
            let cap = Capability::FileRead {
                path: log_path.to_string(),
            };
            let summary = format!("读取日志文件 {}", log_path);

            let prop_id_str = generate_os_random_id("prop-diag").map_err(|e| e.to_string())?;
            let prop_id = ProposalId::new(prop_id_str);
            const AUTHORITATIVE_DEMO_GENERATION: u64 = 1;

            let proposal = OperationProposal::new(
                prop_id.clone(),
                ProposalOrigin::AiSuggestion {
                    model_id: "deepseek-v3".to_string(),
                    diagnostic_reason: "诊断审查: 查看服务报错详情".to_string(),
                },
                HostId::new(&host_id),
                SessionId::new(&session_id),
                AUTHORITATIVE_DEMO_GENERATION,
                broker.policy().revision,
                cap.clone(),
                summary.clone(),
                now_utc,
                now_utc + broker.policy().max_proposal_validity_secs,
            )
            .map_err(|e| e.to_string())?;

            broker
                .store_pending_proposal(proposal.clone())
                .map_err(|e| e.to_string())?;
            let eval = broker.evaluate_proposal(&proposal);

            let card = ProposedOperationCard {
                proposal_id: proposal.id.to_string(),
                digest: proposal.digest.to_string(),
                host_id: host_id.clone(),
                capability: cap.display_name().to_string(),
                command: proposal.exact_command.clone(),
                summary,
                risk: eval.risk_level.as_str().to_string(),
                requires_confirmation: eval.requires_user_confirmation,
                expires_at_utc: proposal.expires_at_utc,
            };

            (
                format!("[演示模式] 已为您生成读取「{}」的安全审查提案。", log_path),
                Some(vec![
                    ChecklistItem {
                        text: "定位关键错误日志路径".to_string(),
                        completed: true,
                    },
                    ChecklistItem {
                        text: "安全审查并提取日志片段".to_string(),
                        completed: false,
                    },
                ]),
                Some(vec![format!("日志路径: {}", log_path)]),
                Some(card),
            )
        } else {
            let mut ev = vec![format!("当前关联主机: {}", host_id)];
            ev.extend(context_evidence);

            (
                format!(
                    "[演示模式] 已收到您的问题：「{}」。\nShellaxon 处于演示隔离状态。在生产环境中，请配置实际的 AI 提供商以启用真实智能流式诊断。",
                    prompt
                ),
                Some(vec![
                    ChecklistItem { text: "上下文脱敏校验".to_string(), completed: true },
                    ChecklistItem { text: "演示模板匹配".to_string(), completed: true },
                ]),
                Some(ev),
                None,
            )
        };

        let assistant_msg = self.record_exchange(
            conversation_id.as_deref(),
            &host_id,
            raw_prompt,
            &reply_content,
            checklist,
            evidence,
            proposed_op,
            now_utc,
        )?;

        Ok(assistant_msg)
    }

    /// Primary diagnostic processing entry point.
    /// In production mode (`!req.is_demo`), substring matching is strictly prohibited.
    pub fn process_prompt(
        &mut self,
        broker: &mut SecurityBroker,
        req: AiChatRequest,
        now_utc: i64,
    ) -> Result<AiChatMessage, String> {
        if req.is_demo {
            self.process_demo_prompt(broker, req, now_utc)
        } else {
            // In non-demo production conversations, hardcoded replies are eliminated.
            // Production conversations MUST invoke the real streaming provider path.
            Err(
                "生产模式下必须配置并调用真实 AI 提供商进行流式诊断，禁止使用硬编码答复。"
                    .to_string(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::model::ContextSnippet;
    use crate::security::broker::MockClock;
    use crate::security::policy::SecurityPolicy;
    use std::fs;
    use std::sync::Arc;

    /// A real installation must open the assistant with an empty conversation.
    ///
    /// Regression guard: the engine used to seed a fixture 502 diagnosis, which a
    /// real host would then display as if it had been produced for that host.
    #[test]
    fn test_new_engine_starts_without_demo_conversation() {
        let engine = DiagnosticEngine::new(None);
        assert_eq!(engine.conversations().conversation_count(), 0);
    }

    #[test]
    fn test_demo_conversation_requires_explicit_opt_in() {
        let engine = DiagnosticEngine::new_with_demo_fixtures(None);
        let listed = engine.conversations().list(Some(crate::api::DEMO_HOST_ID));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].message_count, 2);
    }

    /// A demo request that names no session must be rejected, not attributed to a
    /// fixture host. The engine used to invent `web-prod-01` / `sess-demo-01`,
    /// which produced a proposal aimed at infrastructure that does not exist.
    #[test]
    fn test_unbound_demo_request_fails_closed_instead_of_inventing_a_host() {
        let clock = Arc::new(MockClock::new(1700000000));
        let mut broker = SecurityBroker::new(SecurityPolicy::default(), clock);
        let mut engine = DiagnosticEngine::new(None);

        let req = AiChatRequest {
            prompt: "重启 nginx 服务".to_string(),
            host_id: None,
            session_id: None,
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: Vec::new(),
            is_demo: true,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let err = engine
            .process_prompt(&mut broker, req, 1700000000)
            .expect_err("unbound demo request must not succeed");
        assert!(err.contains("cannot be empty"), "unexpected error: {err}");
        // Nothing was recorded against any host.
        assert_eq!(engine.conversations().conversation_count(), 0);
    }

    #[test]
    fn test_diagnostic_engine_502_produces_pending_proposal_in_demo_mode() {
        let clock = Arc::new(MockClock::new(1700000000));
        let mut broker = SecurityBroker::new(SecurityPolicy::default(), clock);
        let mut engine = DiagnosticEngine::new(None);

        let req = AiChatRequest {
            prompt: "服务器出现 502 报错，请帮我排查并启动 app".to_string(),
            host_id: Some("web-prod-01".to_string()),
            session_id: Some("sess-demo-01".to_string()),
            include_terminal_buffer: true,
            include_nginx_log: true,
            custom_context: vec![ContextSnippet {
                title: "测试上下文".to_string(),
                content: "db_password=SecretPass123!".to_string(),
                filename: None,
            }],
            is_demo: true,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res = engine
            .process_prompt(&mut broker, req, 1700000000)
            .expect("process prompt");
        assert_eq!(res.role, "assistant");
        assert!(res.content.contains("[演示模式]"));
        assert!(res.checklist.is_some());

        // Invariant: Proposed operation card exists with valid digest and requires confirmation
        let op = res
            .proposed_operation
            .expect("must have proposed operation");
        assert_eq!(op.host_id, "web-prod-01");
        assert_eq!(op.capability, "service:control");
        assert!(op.requires_confirmation);
        assert_eq!(op.digest.len(), 64);

        // Invariant: Proposal was stored in broker's pending proposals store
        assert_eq!(broker.pending_proposals_count(), 1);
        let pending = broker
            .get_pending_proposal(&ProposalId::new(&op.proposal_id))
            .expect("pending proposal");
        assert_eq!(pending.digest.to_string(), op.digest);

        // Verify context evidence was redacted
        if let Some(evidence) = res.evidence {
            for ev in evidence {
                assert!(!ev.contains("SecretPass123!"));
            }
        }
    }

    #[test]
    fn test_non_demo_prompt_fails_closed_without_hardcoded_replies() {
        let clock = Arc::new(MockClock::new(1700000000));
        let mut broker = SecurityBroker::new(SecurityPolicy::default(), clock);
        let mut engine = DiagnosticEngine::new(None);

        let req = AiChatRequest {
            prompt: "排查 502 错误并重启服务".to_string(),
            host_id: Some("web-prod-01".to_string()),
            session_id: Some("sess-01".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: Vec::new(),
            is_demo: false, // Production!
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let res = engine.process_prompt(&mut broker, req, 1700000000);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("生产模式下必须配置并调用真实 AI 提供商"));
    }

    #[test]
    fn test_conversation_durable_persistence() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_conv_test_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        let clock = Arc::new(MockClock::new(1700000000));
        let mut broker = SecurityBroker::new(SecurityPolicy::default(), clock);
        let mut engine = DiagnosticEngine::new(Some(storage.clone()));

        let req = AiChatRequest {
            prompt: "重启 nginx 服务".to_string(),
            host_id: Some("web-prod-01".to_string()),
            session_id: Some("sess-demo-01".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: Vec::new(),
            is_demo: true,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };
        engine
            .process_prompt(&mut broker, req, 1700000000)
            .expect("prompt");

        // The engine starts empty, so whatever it holds now was produced by this
        // test. Durability is about that content surviving, not about fixtures.
        let produced: usize = engine
            .conversations()
            .list(None)
            .iter()
            .map(|c| c.message_count)
            .sum();
        assert!(produced >= 1, "prompt should have recorded a conversation");

        // Open new engine from same storage
        let engine2 = DiagnosticEngine::new(Some(storage));
        let restored: usize = engine2
            .conversations()
            .list(None)
            .iter()
            .map(|c| c.message_count)
            .sum();
        assert_eq!(restored, produced);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
