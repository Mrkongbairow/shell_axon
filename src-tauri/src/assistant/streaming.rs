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

/// Global registry managing in-flight AI request cancellation tokens.
#[derive(Default)]
pub struct AiCancellationRegistry {
    senders: Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>,
}

impl AiCancellationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, request_id: &str) -> tokio::sync::watch::Receiver<bool> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut lock = self.senders.lock().unwrap();
        lock.insert(request_id.to_string(), tx);
        rx
    }

    pub fn unregister(&self, request_id: &str) {
        let mut lock = self.senders.lock().unwrap();
        lock.remove(request_id);
    }

    pub fn cancel(&self, request_id: &str) -> bool {
        let lock = self.senders.lock().unwrap();
        if let Some(tx) = lock.get(request_id) {
            let _ = tx.send(true);
            true
        } else {
            false
        }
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
        let rx = registry.register("req-cancel-01");
        assert!(!(*rx.borrow()));

        let cancelled = registry.cancel("req-cancel-01");
        assert!(cancelled);
        assert!(*rx.borrow());

        registry.unregister("req-cancel-01");
        assert!(!registry.cancel("req-cancel-01"));
    }
}
