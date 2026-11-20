//! Real SSH PTY session actor, bounded event streaming, and generation lifecycle.
//!
//! Enforces Security and Stability Invariants:
//! 1. One dedicated async actor task per active non-demo SSH session channel.
//! 2. Exclusively owns the russh channel; external callers send typed commands over a bounded mpsc channel.
//! 3. Output streams with monotonically increasing sequence numbers and per-session isolation.
//! 4. Bounded queue limits and explicit backpressure handling; no unbounded output buffers.
//! 5. Terminal ANSI bytes preserved for xterm rendering; never passed to AI prompt paths.
//! 6. Single lifecycle termination event and generation guards preventing stale tasks from mutating newer reconnects.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

pub const EVENT_TERMINAL_OUTPUT: &str = "shellaxon://terminal-output";
pub const EVENT_TERMINAL_STATE: &str = "shellaxon://terminal-state";

pub const MAX_TERMINAL_CHUNK_BYTES: usize = 16384; // 16 KiB chunk boundary
pub const PTY_COMMAND_QUEUE_LIMIT: usize = 256;
pub const MIN_TERMINAL_COLS: u16 = 1;
pub const MAX_TERMINAL_COLS: u16 = 1000;
pub const MIN_TERMINAL_ROWS: u16 = 1;
pub const MAX_TERMINAL_ROWS: u16 = 1000;
pub const DEFAULT_TERMINAL_TYPE: &str = "xterm-256color";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalOutputKind {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalOutputEvent {
    pub session_id: String,
    pub generation: u64,
    pub sequence: u64,
    pub kind: TerminalOutputKind,
    /// Base64-encoded raw bytes for lossless ANSI and UTF-8 multibyte rendering
    pub data_base64: String,
    /// Lossy UTF-8 string representation for diagnostic logs
    pub text: String,
    pub timestamp_utc: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalLifecycleState {
    Connecting,
    Connected,
    Disconnected,
    Eof,
    Exit,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalStateEvent {
    pub session_id: String,
    pub generation: u64,
    pub sequence: u64,
    pub state: TerminalLifecycleState,
    pub exit_status: Option<u32>,
    pub error_message: Option<String>,
    pub timestamp_utc: i64,
}

#[derive(Debug)]
pub enum PtyCommand {
    Input { bytes: Vec<u8> },
    Resize { cols: u16, rows: u16 },
    Close,
}

/// Abstract sink for emitting terminal events to Tauri webview or test collectors.
pub trait TerminalEventSink: Send + Sync {
    fn emit_output(&self, event: &TerminalOutputEvent) -> Result<(), String>;
    fn emit_state(&self, event: &TerminalStateEvent) -> Result<(), String>;
}

/// Thread-safe in-memory sink for unit testing and headless validation.
#[derive(Default, Clone)]
pub struct InMemoryEventSink {
    output_events: Arc<std::sync::Mutex<Vec<TerminalOutputEvent>>>,
    state_events: Arc<std::sync::Mutex<Vec<TerminalStateEvent>>>,
}

impl InMemoryEventSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn output_events(&self) -> Vec<TerminalOutputEvent> {
        self.output_events.lock().unwrap().clone()
    }

    pub fn state_events(&self) -> Vec<TerminalStateEvent> {
        self.state_events.lock().unwrap().clone()
    }

    pub fn clear(&self) {
        self.output_events.lock().unwrap().clear();
        self.state_events.lock().unwrap().clear();
    }
}

impl TerminalEventSink for InMemoryEventSink {
    fn emit_output(&self, event: &TerminalOutputEvent) -> Result<(), String> {
        self.output_events.lock().unwrap().push(event.clone());
        Ok(())
    }

    fn emit_state(&self, event: &TerminalStateEvent) -> Result<(), String> {
        self.state_events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

/// Bounded control handle to an active PTY session actor.
#[derive(Clone)]
pub struct PtySessionHandle {
    pub session_id: String,
    pub generation: u64,
    pub sender: mpsc::Sender<PtyCommand>,
    pub cancel_token: Arc<AtomicBool>,
}

impl PtySessionHandle {
    pub fn send_input(&self, bytes: Vec<u8>) -> Result<(), String> {
        if self.cancel_token.load(Ordering::SeqCst) {
            return Err("终端会话已被取消".to_string());
        }
        self.sender
            .try_send(PtyCommand::Input { bytes })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => {
                    "终端输入队列已满 (Backpressure limit reached)".to_string()
                }
                mpsc::error::TrySendError::Closed(_) => "终端控制通道已关闭".to_string(),
            })
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
            || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
        {
            return Err(format!(
                "终端行列数超出安全范围 (cols: {}-{}, rows: {}-{})",
                MIN_TERMINAL_COLS, MAX_TERMINAL_COLS, MIN_TERMINAL_ROWS, MAX_TERMINAL_ROWS
            ));
        }
        self.sender
            .try_send(PtyCommand::Resize { cols, rows })
            .map_err(|e| format!("无法发送终端窗口变更: {}", e))
    }

    pub fn close(&self) -> Result<(), String> {
        self.cancel_token.store(true, Ordering::SeqCst);
        let _ = self.sender.try_send(PtyCommand::Close);
        Ok(())
    }
}

/// Where a PTY actor's output goes.
///
/// Both destinations receive the same bytes: the event sink streams them to the
/// renderer, and the ring retains a bounded normalised copy for AI context. They
/// are grouped so the actor cannot be started with one wired up and the other
/// silently missing.
pub struct PtyOutputSinks {
    pub events: Arc<dyn TerminalEventSink>,
    pub ring: crate::session::output_ring::TerminalOutputStore,
}

/// Whether a PTY actor close reason must be surfaced as an error.
///
/// A reason is benign when the session ended the way it was asked to, or when
/// the remote reported a process exit status. `channel_stream_ended` is the
/// ordinary outcome of a clean shell `exit`: sshd tears the session down after
/// the shell exits and may never send an explicit channel `Close`, so it must
/// not be reported as an error once an exit status has been observed. A silent
/// end with no exit status remains an error.
pub(crate) fn close_reason_is_benign(close_reason: &str, exit_status: Option<u32>) -> bool {
    match close_reason {
        "normal_exit" | "closed_by_command" | "remote_channel_closed" | "cancelled_by_user" => true,
        "channel_stream_ended" => exit_status.is_some(),
        _ => false,
    }
}

/// Runs the single PTY actor task that exclusively owns the russh channel.
///
/// `sinks.ring` receives the same raw bytes that are streamed to the renderer,
/// normalised and bounded, so an AI request can be assembled from text the user
/// can preview. Retaining it here — rather than reconstructing output later — is
/// what makes the exported context the real terminal content.
#[allow(clippy::too_many_arguments)]
pub async fn run_pty_actor<F>(
    session_id: String,
    generation: u64,
    mut channel: russh::Channel<russh::client::Msg>,
    mut cmd_rx: mpsc::Receiver<PtyCommand>,
    cancel_token: Arc<AtomicBool>,
    keepalive_timeout_signal: Arc<AtomicBool>,
    sinks: PtyOutputSinks,
    on_close_callback: F,
) where
    F: Fn(&str, u64, &str) + Send + Sync + 'static,
{
    let event_sink = sinks.events;
    let output_store = sinks.ring;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let mut sequence: u64 = 0;
    let mut close_reason = "normal_exit".to_string();
    let mut exit_status_code: Option<u32> = None;

    loop {
        if cancel_token.load(Ordering::SeqCst) {
            close_reason = "cancelled_by_user".to_string();
            break;
        }

        tokio::select! {
            biased;

            // Priority: handle cancellation signal
            _ = async {
                while !cancel_token.load(Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            } => {
                close_reason = "cancelled_by_user".to_string();
                break;
            }

            // Local control command: raw stdin bytes, resize, close
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(PtyCommand::Input { bytes }) => {
                        if let Err(e) = channel.data(&bytes[..]).await {
                            close_reason = format!("channel_data_error: {}", e);
                            break;
                        }
                    }
                    Some(PtyCommand::Resize { cols, rows }) => {
                        let validated_cols = cols.clamp(MIN_TERMINAL_COLS, MAX_TERMINAL_COLS) as u32;
                        let validated_rows = rows.clamp(MIN_TERMINAL_ROWS, MAX_TERMINAL_ROWS) as u32;
                        let _ = channel.window_change(validated_cols, validated_rows, 0, 0).await;
                    }
                    Some(PtyCommand::Close) => {
                        close_reason = "closed_by_command".to_string();
                        let _ = channel.eof().await;
                        break;
                    }
                    None => {
                        close_reason = "command_sender_dropped".to_string();
                        break;
                    }
                }
            }

            // Remote SSH channel message: stdout, stderr/extended, exit status, EOF, close
            msg_opt = channel.wait() => {
                match msg_opt {
                    Some(russh::ChannelMsg::Data { data }) => {
                        let mut overflow = false;
                        for chunk in data.chunks(MAX_TERMINAL_CHUNK_BYTES) {
                            sequence += 1;
                            let data_base64 = STANDARD.encode(chunk);
                            let text = String::from_utf8_lossy(chunk).to_string();
                            // Retain the real output for AI context export. This is
                            // the only place the exported context comes from, so it
                            // can never diverge from what the user saw.
                            output_store.append(&session_id, generation, chunk);
                            let event = TerminalOutputEvent {
                                session_id: session_id.clone(),
                                generation,
                                sequence,
                                kind: TerminalOutputKind::Stdout,
                                data_base64,
                                text,
                                timestamp_utc: chrono::Utc::now().timestamp(),
                            };
                            if let Err(e) = event_sink.emit_output(&event) {
                                close_reason = format!("event_sink_overflow_error: {}", e);
                                overflow = true;
                                break;
                            }
                        }
                        if overflow {
                            break;
                        }
                    }
                    Some(russh::ChannelMsg::ExtendedData { data, ext: _ }) => {
                        let mut overflow = false;
                        for chunk in data.chunks(MAX_TERMINAL_CHUNK_BYTES) {
                            sequence += 1;
                            let data_base64 = STANDARD.encode(chunk);
                            let text = String::from_utf8_lossy(chunk).to_string();
                            output_store.append(&session_id, generation, chunk);
                            let event = TerminalOutputEvent {
                                session_id: session_id.clone(),
                                generation,
                                sequence,
                                kind: TerminalOutputKind::Stderr,
                                data_base64,
                                text,
                                timestamp_utc: chrono::Utc::now().timestamp(),
                            };
                            if let Err(e) = event_sink.emit_output(&event) {
                                close_reason = format!("event_sink_overflow_error: {}", e);
                                overflow = true;
                                break;
                            }
                        }
                        if overflow {
                            break;
                        }
                    }
                    Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                        exit_status_code = Some(exit_status);
                        sequence += 1;
                        let event = TerminalStateEvent {
                            session_id: session_id.clone(),
                            generation,
                            sequence,
                            state: TerminalLifecycleState::Exit,
                            exit_status: Some(exit_status),
                            error_message: None,
                            timestamp_utc: chrono::Utc::now().timestamp(),
                        };
                        let _ = event_sink.emit_state(&event);
                    }
                    Some(russh::ChannelMsg::Eof) => {
                        sequence += 1;
                        let event = TerminalStateEvent {
                            session_id: session_id.clone(),
                            generation,
                            sequence,
                            state: TerminalLifecycleState::Eof,
                            exit_status: exit_status_code,
                            error_message: None,
                            timestamp_utc: chrono::Utc::now().timestamp(),
                        };
                        let _ = event_sink.emit_state(&event);
                    }
                    Some(russh::ChannelMsg::Close) => {
                        close_reason = "remote_channel_closed".to_string();
                        break;
                    }
                    None => {
                        if cancel_token.load(Ordering::SeqCst) {
                            close_reason = "cancelled_by_user".to_string();
                        } else if exit_status_code.is_none()
                            && keepalive_timeout_signal.load(Ordering::SeqCst)
                        {
                            close_reason = "keepalive_timeout".to_string();
                        } else {
                            close_reason = "channel_stream_ended".to_string();
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    // Emit exactly one Disconnected lifecycle event upon actor termination
    sequence += 1;
    let final_state_event = TerminalStateEvent {
        session_id: session_id.clone(),
        generation,
        sequence,
        state: TerminalLifecycleState::Disconnected,
        exit_status: exit_status_code,
        error_message: if close_reason_is_benign(&close_reason, exit_status_code) {
            None
        } else {
            Some(crate::security::redaction::sanitize_error_message(
                &close_reason,
            ))
        },
        timestamp_utc: chrono::Utc::now().timestamp(),
    };
    let _ = event_sink.emit_state(&final_state_event);

    // Call on_close callback: guarantees only current generation mutates state
    on_close_callback(&session_id, generation, &close_reason);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_serialization_contract() {
        let out_event = TerminalOutputEvent {
            session_id: "sess-01".to_string(),
            generation: 2,
            sequence: 42,
            kind: TerminalOutputKind::Stdout,
            data_base64: "aGVsbG8=".to_string(),
            text: "hello".to_string(),
            timestamp_utc: 1700000000,
        };
        let json = serde_json::to_string(&out_event).expect("serialize");
        assert!(json.contains("\"sessionId\":\"sess-01\""));
        assert!(json.contains("\"generation\":2"));
        assert!(json.contains("\"sequence\":42"));
        assert!(json.contains("\"kind\":\"stdout\""));
        assert!(json.contains("\"dataBase64\":\"aGVsbG8=\""));
        assert!(json.contains("\"text\":\"hello\""));
        assert!(json.contains("\"timestampUtc\":1700000000"));

        let state_event = TerminalStateEvent {
            session_id: "sess-01".to_string(),
            generation: 2,
            sequence: 43,
            state: TerminalLifecycleState::Disconnected,
            exit_status: Some(0),
            error_message: None,
            timestamp_utc: 1700000001,
        };
        let s_json = serde_json::to_string(&state_event).expect("serialize");
        assert!(s_json.contains("\"sessionId\":\"sess-01\""));
        assert!(s_json.contains("\"state\":\"disconnected\""));
        assert!(s_json.contains("\"exitStatus\":0"));
    }

    #[test]
    fn test_pty_session_handle_backpressure_and_validation() {
        let (tx, _rx) = mpsc::channel(2);
        let cancel = Arc::new(AtomicBool::new(false));
        let handle = PtySessionHandle {
            session_id: "sess-bp".to_string(),
            generation: 1,
            sender: tx,
            cancel_token: cancel.clone(),
        };

        // Two successful sends fill the channel capacity of 2
        assert!(handle.send_input(b"echo 1\n".to_vec()).is_ok());
        assert!(handle.send_input(b"echo 2\n".to_vec()).is_ok());

        // Third send must trigger backpressure error deterministically
        let err = handle.send_input(b"echo 3\n".to_vec());
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Backpressure limit reached"));

        // Invalid resize bounds must be rejected
        assert!(handle.resize(0, 24).is_err());
        assert!(handle.resize(80, 0).is_err());
        assert!(handle.resize(1001, 24).is_err());
        assert!(handle.resize(80, 1001).is_err());

        // Cancellation prevents further inputs
        cancel.store(true, Ordering::SeqCst);
        let cancel_err = handle.send_input(b"ls\n".to_vec());
        assert!(cancel_err.is_err());
        assert!(cancel_err.unwrap_err().contains("已被取消"));
    }

    #[test]
    fn test_in_memory_event_sink_isolation() {
        let sink = InMemoryEventSink::new();
        let ev1 = TerminalOutputEvent {
            session_id: "sess-A".to_string(),
            generation: 1,
            sequence: 1,
            kind: TerminalOutputKind::Stdout,
            data_base64: "YWJj".to_string(),
            text: "abc".to_string(),
            timestamp_utc: 100,
        };
        let ev2 = TerminalOutputEvent {
            session_id: "sess-B".to_string(),
            generation: 1,
            sequence: 1,
            kind: TerminalOutputKind::Stdout,
            data_base64: "eHl6".to_string(),
            text: "xyz".to_string(),
            timestamp_utc: 101,
        };

        sink.emit_output(&ev1).unwrap();
        sink.emit_output(&ev2).unwrap();

        let outs = sink.output_events();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].session_id, "sess-A");
        assert_eq!(outs[1].session_id, "sess-B");
    }

    /// A clean shell `exit` must not be reported as an error.
    ///
    /// This is the Docker-free regression guard for the end-to-end finding that
    /// `exit` produced a `Disconnected` event with `exit_status: Some(0)` but a
    /// non-null `error_message`.
    #[test]
    fn close_reason_benign_classification() {
        // Expected terminations are never errors.
        assert!(close_reason_is_benign("normal_exit", None));
        assert!(close_reason_is_benign("closed_by_command", None));
        assert!(close_reason_is_benign("remote_channel_closed", None));
        assert!(close_reason_is_benign("cancelled_by_user", None));

        // A stream that ends after the remote reported an exit status is a clean
        // exit, even without an explicit channel Close.
        assert!(close_reason_is_benign("channel_stream_ended", Some(0)));
        assert!(close_reason_is_benign("channel_stream_ended", Some(130)));

        // A silent end with no exit status is still a real error.
        assert!(!close_reason_is_benign("channel_stream_ended", None));

        // Genuine faults stay errors regardless of exit status.
        assert!(!close_reason_is_benign("keepalive_timeout", None));
        assert!(!close_reason_is_benign("channel_data_error: boom", Some(0)));
        assert!(!close_reason_is_benign("command_sender_dropped", None));
    }

    #[test]
    fn test_terminal_state_event_exit_and_eof_semantics() {
        let sink = InMemoryEventSink::new();
        let session_id = "sess-pty-lifecycle".to_string();
        let generation = 3;

        // Clean exit 0
        let exit_ev = TerminalStateEvent {
            session_id: session_id.clone(),
            generation,
            sequence: 1,
            state: TerminalLifecycleState::Exit,
            exit_status: Some(0),
            error_message: None,
            timestamp_utc: 1700000010,
        };
        sink.emit_state(&exit_ev).unwrap();

        // Remote EOF
        let eof_ev = TerminalStateEvent {
            session_id: session_id.clone(),
            generation,
            sequence: 2,
            state: TerminalLifecycleState::Eof,
            exit_status: Some(0),
            error_message: None,
            timestamp_utc: 1700000011,
        };
        sink.emit_state(&eof_ev).unwrap();

        // Final clean disconnect
        let disc_ev = TerminalStateEvent {
            session_id: session_id.clone(),
            generation,
            sequence: 3,
            state: TerminalLifecycleState::Disconnected,
            exit_status: Some(0),
            error_message: None,
            timestamp_utc: 1700000012,
        };
        sink.emit_state(&disc_ev).unwrap();

        let events = sink.state_events();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].state, TerminalLifecycleState::Exit);
        assert_eq!(events[0].exit_status, Some(0));
        assert_eq!(events[0].error_message, None);

        assert_eq!(events[1].state, TerminalLifecycleState::Eof);
        assert_eq!(events[1].exit_status, Some(0));
        assert_eq!(events[1].sequence, 2);

        assert_eq!(events[2].state, TerminalLifecycleState::Disconnected);
        assert_eq!(events[2].exit_status, Some(0));
        assert_eq!(events[2].error_message, None);
        assert_eq!(events[2].sequence, 3);
    }

    #[test]
    fn test_abnormal_disconnect_reason_sanitization_and_bounding() {
        let sensitive_reason =
            "channel_data_error: connection dropped with password=SuperSecretPassword123 and token=Bearer test-token-12345";
        let sanitized = crate::security::redaction::sanitize_error_message(sensitive_reason);
        assert!(!sanitized.contains("SuperSecretPassword123"));
        assert!(sanitized.contains("[REDACTED_SECRET]"));

        // Oversized reason is truncated and bounded to MAX_ERROR_MESSAGE_BYTES
        let oversized = format!("channel_data_error: {}", "A".repeat(2048));
        let bounded = crate::security::redaction::sanitize_error_message(&oversized);
        assert!(bounded.len() <= crate::security::redaction::MAX_ERROR_MESSAGE_BYTES + 32);
        assert!(bounded.contains("[error truncated]"));
    }
}
