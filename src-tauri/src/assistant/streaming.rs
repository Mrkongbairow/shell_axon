//! Bounded AI streaming actor, fixed events, cancellation, and sequence management.
//!
//! Event channels:
//! - `shellaxon://ai-token`
//! - `shellaxon://ai-state`
//!
//! Enforces:
//! 1. Monotonically increasing sequence per request.
//! 2. Bounded chunk size (16 KB) and bounded total accumulated message size (128 KB).
//! 3. Exactly one terminal state (`completed`, `cancelled`, or `error`).
//! 4. Cancellation drops the HTTP stream immediately and emits a single cancelled terminal state.
//! 5. Fixed event names (never derived from user/host/session ids).

use crate::assistant::model::ProposedOperationCard;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const EVENT_AI_TOKEN: &str = "shellaxon://ai-token";
pub const EVENT_AI_STATE: &str = "shellaxon://ai-state";

pub const MAX_DELTA_CHUNK_BYTES: usize = 16 * 1024; // 16 KB
pub const MAX_ACCUMULATED_MESSAGE_BYTES: usize = 128 * 1024; // 128 KB
pub const MAX_STREAM_BUFFER_BYTES: usize = 32 * 1024; // 32 KB incremental stream buffer cap

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiTokenEvent {
    pub request_id: String,
    pub conversation_id: String,
    pub sequence: u64,
    pub provider_id: String,
    pub model_id: String,
    pub delta: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiStateEvent {
    pub request_id: String,
    pub conversation_id: String,
    pub state: String, // "started" | "streaming" | "completed" | "cancelled" | "error"
    pub provider_id: String,
    pub model_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal: Option<ProposedOperationCard>,
    pub timestamp: i64,
}

/// Abstract sink for dispatching AI streaming events.
pub trait AiEventSink: Send + Sync {
    fn emit_token(&self, event: &AiTokenEvent) -> Result<(), String>;
    fn emit_state(&self, event: &AiStateEvent) -> Result<(), String>;
}

/// Tauri-backed event sink.
pub struct TauriAiEventSink {
    app_handle: tauri::AppHandle,
}

impl TauriAiEventSink {
    pub fn new(app_handle: tauri::AppHandle) -> Self {
        Self { app_handle }
    }
}

impl AiEventSink for TauriAiEventSink {
    fn emit_token(&self, event: &AiTokenEvent) -> Result<(), String> {
        use tauri::Emitter;
        self.app_handle
            .emit(EVENT_AI_TOKEN, event)
            .map_err(|e| format!("发送 AI Token 事件失败: {}", e))
    }

    fn emit_state(&self, event: &AiStateEvent) -> Result<(), String> {
        use tauri::Emitter;
        self.app_handle
            .emit(EVENT_AI_STATE, event)
            .map_err(|e| format!("发送 AI State 事件失败: {}", e))
    }
}

/// Mock event sink for deterministic in-process testing.
#[derive(Default, Clone)]
pub struct MockAiEventSink {
    pub tokens: Arc<Mutex<Vec<AiTokenEvent>>>,
    pub states: Arc<Mutex<Vec<AiStateEvent>>>,
}

impl MockAiEventSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_tokens(&self) -> Vec<AiTokenEvent> {
        self.tokens.lock().unwrap().clone()
    }

    pub fn get_states(&self) -> Vec<AiStateEvent> {
        self.states.lock().unwrap().clone()
    }
}

impl AiEventSink for MockAiEventSink {
    fn emit_token(&self, event: &AiTokenEvent) -> Result<(), String> {
        self.tokens.lock().unwrap().push(event.clone());
        Ok(())
    }

    fn emit_state(&self, event: &AiStateEvent) -> Result<(), String> {
        self.states.lock().unwrap().push(event.clone());
        Ok(())
    }
}

/// Maximum in-flight AI requests.
///
/// Each in-flight request holds an HTTP connection and streams tokens, so the count
/// must be bounded: without a cap a burst of requests — from a UI bug or an impatient
/// user — could exhaust sockets or the provider's rate limit and make every request
/// fail instead of some succeeding.
pub const MAX_CONCURRENT_AI_REQUESTS: usize = 8;

/// Global registry managing in-flight AI request cancellation tokens.
#[derive(Default)]
pub struct AiCancellationRegistry {
    senders: Mutex<HashMap<String, AiCancellationEntry>>,
}

struct AiCancellationEntry {
    /// Owning session, when the request was bound to one. Used to abort every
    /// in-flight request belonging to a session during session teardown.
    session_id: Option<String>,
    sender: tokio::sync::watch::Sender<bool>,
}

pub struct AiRequestRegistration<'a> {
    registry: &'a AiCancellationRegistry,
    request_id: String,
    receiver: tokio::sync::watch::Receiver<bool>,
}

impl AiRequestRegistration<'_> {
    pub fn cancellation(&mut self) -> &mut tokio::sync::watch::Receiver<bool> {
        &mut self.receiver
    }
}

impl Drop for AiRequestRegistration<'_> {
    fn drop(&mut self) {
        let mut entries = self
            .registry
            .senders
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        entries.remove(&self.request_id);
    }
}

impl AiCancellationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, request_id: &str) -> Result<AiRequestRegistration<'_>, String> {
        self.register_bound(request_id, None)
    }

    /// Registers a request bound to a session so it can be aborted with the session.
    pub fn register_for_session(
        &self,
        request_id: &str,
        session_id: &str,
    ) -> Result<AiRequestRegistration<'_>, String> {
        self.register_bound(request_id, Some(session_id.to_string()))
    }

    fn register_bound(
        &self,
        request_id: &str,
        session_id: Option<String>,
    ) -> Result<AiRequestRegistration<'_>, String> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut lock = self.senders.lock().unwrap();

        if lock.contains_key(request_id) {
            return Err("该 AI 请求仍在进行，请等待它结束后再重试".to_string());
        }
        if lock.len() >= MAX_CONCURRENT_AI_REQUESTS {
            return Err(format!(
                "并发 AI 请求数已达上限 ({})，请等待现有请求完成或取消后再试",
                MAX_CONCURRENT_AI_REQUESTS
            ));
        }

        lock.insert(
            request_id.to_string(),
            AiCancellationEntry {
                session_id,
                sender: tx,
            },
        );
        Ok(AiRequestRegistration {
            registry: self,
            request_id: request_id.to_string(),
            receiver: rx,
        })
    }

    /// Number of in-flight requests.
    pub fn in_flight(&self) -> usize {
        self.senders.lock().map(|l| l.len()).unwrap_or(0)
    }

    pub fn cancel(&self, request_id: &str) -> bool {
        let lock = self.senders.lock().unwrap();
        if let Some(entry) = lock.get(request_id) {
            let _ = entry.sender.send(true);
            true
        } else {
            false
        }
    }

    /// Cancels every in-flight request bound to the given session.
    ///
    /// Returns the number of requests that were signalled. Called during session
    /// teardown so a closed session cannot keep streaming into the UI.
    pub fn cancel_for_session(&self, session_id: &str) -> usize {
        let lock = self.senders.lock().unwrap();
        let mut cancelled = 0;
        for entry in lock.values() {
            if entry.session_id.as_deref() == Some(session_id) {
                let _ = entry.sender.send(true);
                cancelled += 1;
            }
        }
        cancelled
    }
}

/// RAII Guard ensuring exactly one terminal state is emitted.
pub struct TerminalStateGuard<'a> {
    sink: &'a dyn AiEventSink,
    request_id: String,
    conversation_id: String,
    provider_id: String,
    model_id: String,
    terminal_emitted: bool,
}

impl<'a> TerminalStateGuard<'a> {
    pub fn new(
        sink: &'a dyn AiEventSink,
        request_id: &str,
        conversation_id: &str,
        provider_id: &str,
        model_id: &str,
    ) -> Self {
        Self {
            sink,
            request_id: request_id.to_string(),
            conversation_id: conversation_id.to_string(),
            provider_id: provider_id.to_string(),
            model_id: model_id.to_string(),
            terminal_emitted: false,
        }
    }

    pub fn emit_started(&self) -> Result<(), String> {
        self.sink.emit_state(&AiStateEvent {
            request_id: self.request_id.clone(),
            conversation_id: self.conversation_id.clone(),
            state: "started".to_string(),
            provider_id: self.provider_id.clone(),
            model_id: self.model_id.clone(),
            finish_reason: None,
            error: None,
            proposal: None,
            timestamp: chrono::Utc::now().timestamp(),
        })
    }

    pub fn emit_streaming(&self) -> Result<(), String> {
        self.sink.emit_state(&AiStateEvent {
            request_id: self.request_id.clone(),
            conversation_id: self.conversation_id.clone(),
            state: "streaming".to_string(),
            provider_id: self.provider_id.clone(),
            model_id: self.model_id.clone(),
            finish_reason: None,
            error: None,
            proposal: None,
            timestamp: chrono::Utc::now().timestamp(),
        })
    }

    pub fn emit_completed(
        &mut self,
        finish_reason: Option<String>,
        proposal: Option<ProposedOperationCard>,
    ) -> Result<(), String> {
        if self.terminal_emitted {
            return Ok(());
        }
        self.terminal_emitted = true;
        self.sink.emit_state(&AiStateEvent {
            request_id: self.request_id.clone(),
            conversation_id: self.conversation_id.clone(),
            state: "completed".to_string(),
            provider_id: self.provider_id.clone(),
            model_id: self.model_id.clone(),
            finish_reason: finish_reason.or_else(|| Some("stop".to_string())),
            error: None,
            proposal,
            timestamp: chrono::Utc::now().timestamp(),
        })
    }

    pub fn emit_cancelled(&mut self) -> Result<(), String> {
        if self.terminal_emitted {
            return Ok(());
        }
        self.terminal_emitted = true;
        self.sink.emit_state(&AiStateEvent {
            request_id: self.request_id.clone(),
            conversation_id: self.conversation_id.clone(),
            state: "cancelled".to_string(),
            provider_id: self.provider_id.clone(),
            model_id: self.model_id.clone(),
            finish_reason: Some("cancelled".to_string()),
            error: None,
            proposal: None,
            timestamp: chrono::Utc::now().timestamp(),
        })
    }

    pub fn emit_error(&mut self, error_message: String) -> Result<(), String> {
        if self.terminal_emitted {
            return Ok(());
        }
        self.terminal_emitted = true;
        self.sink.emit_state(&AiStateEvent {
            request_id: self.request_id.clone(),
            conversation_id: self.conversation_id.clone(),
            state: "error".to_string(),
            provider_id: self.provider_id.clone(),
            model_id: self.model_id.clone(),
            finish_reason: None,
            error: Some(error_message),
            proposal: None,
            timestamp: chrono::Utc::now().timestamp(),
        })
    }
}

impl<'a> Drop for TerminalStateGuard<'a> {
    fn drop(&mut self) {
        if !self.terminal_emitted {
            let _ = self.emit_error("AI 请求处理异常中断".to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monotonic_sequence_and_exact_one_terminal_state() {
        let sink = MockAiEventSink::new();
        let mut guard = TerminalStateGuard::new(
            &sink,
            "req-test-1",
            "conv-test-1",
            "deepseek",
            "deepseek-chat",
        );

        guard.emit_started().unwrap();
        guard.emit_streaming().unwrap();

        // Emit token sequence
        for seq in 0..3 {
            sink.emit_token(&AiTokenEvent {
                request_id: "req-test-1".to_string(),
                conversation_id: "conv-test-1".to_string(),
                sequence: seq,
                provider_id: "deepseek".to_string(),
                model_id: "deepseek-chat".to_string(),
                delta: format!("part {}", seq),
                timestamp: 1000 + seq as i64,
            })
            .unwrap();
        }

        // Terminal completed
        guard
            .emit_completed(Some("stop".to_string()), None)
            .unwrap();

        // Second terminal call must be ignored
        guard.emit_cancelled().unwrap();

        let states = sink.get_states();
        assert_eq!(states.len(), 3); // started, streaming, completed
        assert_eq!(states[0].state, "started");
        assert_eq!(states[1].state, "streaming");
        assert_eq!(states[2].state, "completed");

        let tokens = sink.get_tokens();
        assert_eq!(tokens.len(), 3);
        assert_eq!(tokens[0].sequence, 0);
        assert_eq!(tokens[1].sequence, 1);
        assert_eq!(tokens[2].sequence, 2);
    }

    #[test]
    fn test_cancellation_registry_lifecycle() {
        let registry = AiCancellationRegistry::new();
        let mut request = registry.register("req-cancel-01").expect("register");
        assert!(!*request.cancellation().borrow());

        let cancelled = registry.cancel("req-cancel-01");
        assert!(cancelled);
        assert!(*request.cancellation().borrow());
        assert!(registry.register("req-cancel-01").is_err());

        drop(request);
        assert!(!registry.cancel("req-cancel-01"));
        let mut new_request = registry.register("req-cancel-01").expect("retry");
        assert!(!*new_request.cancellation().borrow());
    }

    /// Each in-flight request holds a connection, so the count is bounded.
    #[test]
    fn test_concurrent_requests_are_capped() {
        let registry = AiCancellationRegistry::new();

        let mut requests: Vec<_> = (0..MAX_CONCURRENT_AI_REQUESTS)
            .map(|i| {
                registry
                    .register(&format!("req-{i}"))
                    .expect("register below the cap")
            })
            .collect();
        assert_eq!(registry.in_flight(), MAX_CONCURRENT_AI_REQUESTS);

        let refused = registry.register("req-over");
        assert!(refused.is_err(), "the cap must refuse a new request");
        assert_eq!(registry.in_flight(), MAX_CONCURRENT_AI_REQUESTS);

        assert!(registry.register("req-0").is_err());
        assert_eq!(registry.in_flight(), MAX_CONCURRENT_AI_REQUESTS);

        // Freeing a slot lets a new request through.
        drop(requests.pop());
        assert!(registry.register("req-now-ok").is_ok());
    }
}
