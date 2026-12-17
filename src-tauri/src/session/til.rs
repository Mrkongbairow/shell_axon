//! TIL local terminal transport.
//!
//! Scope
//! -----
//! A TIL host launches one allowlisted local shell inside a native PTY
//! (ConPTY on Windows, openpty on Unix). It is a local terminal, not a network
//! protocol: the host record's `host` field selects the shell, and its port is
//! always 0.
//!
//! Boundaries
//! ----------
//! * Only allowlisted shell selectors are accepted; arbitrary executables and
//!   arguments cannot be launched from a host record.
//! * The isolated trial profile disables local shell access.
//! * Input is bounded and output uses the same event/ring path as SSH PTY.
//! * Closing a session kills the child and drops the PTY; the shell never
//!   outlives its session.

use base64::Engine as _;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::hosts::model::{resolve_til_shell, validate_til_shell};
use crate::session::output_ring::TerminalOutputStore;
use crate::session::pty::{
    TerminalEventSink, TerminalLifecycleState, TerminalOutputEvent, TerminalOutputKind,
    TerminalStateEvent,
};

pub const TIL_MAX_INPUT_BYTES: usize = 4096;
pub const TIL_INPUT_QUEUE_LIMIT: usize = 64;
pub const TIL_READ_BUFFER_BYTES: usize = 8192;
const TIL_POLL_INTERVAL: Duration = Duration::from_millis(50);
const TIL_READER_JOIN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub enum TilCommand {
    Input { bytes: Vec<u8> },
    Resize { cols: u16, rows: u16 },
    Close,
}

/// Configuration for one TIL session actor.
pub struct TilSessionConfig {
    pub session_id: String,
    pub generation: u64,
    pub shell: String,
    pub cancel_token: Arc<AtomicBool>,
    pub sink: Arc<dyn TerminalEventSink>,
    pub ring: TerminalOutputStore,
}

/// Bounded control handle to a running local-shell actor.
#[derive(Clone)]
pub struct TilSessionHandle {
    pub session_id: String,
    pub generation: u64,
    pub cancel_token: Arc<AtomicBool>,
    input_tx: mpsc::SyncSender<TilCommand>,
}

impl TilSessionHandle {
    pub fn send_input(&self, bytes: Vec<u8>) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > TIL_MAX_INPUT_BYTES {
            return Err(format!(
                "本地终端输入超过最大限制 ({} 字节)",
                TIL_MAX_INPUT_BYTES
            ));
        }
        if self.cancel_token.load(Ordering::SeqCst) {
            return Err("本地终端会话已被取消".to_string());
        }
        self.input_tx
            .try_send(TilCommand::Input { bytes })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => {
                    "本地终端输入队列已满 (Backpressure limit reached)".to_string()
                }
                mpsc::TrySendError::Disconnected(_) => "本地终端控制通道已关闭".to_string(),
            })
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        if self.cancel_token.load(Ordering::SeqCst) {
            return Err("本地终端会话已被取消".to_string());
        }
        self.input_tx
            .try_send(TilCommand::Resize { cols, rows })
            .map_err(|error| format!("无法调整本地终端窗口: {}", error))
    }

    pub fn close(&self) -> Result<(), String> {
        self.cancel_token.store(true, Ordering::SeqCst);
        let _ = self.input_tx.try_send(TilCommand::Close);
        Ok(())
    }
}

struct TilRuntime {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
    reader: Box<dyn Read + Send>,
    input_rx: mpsc::Receiver<TilCommand>,
}

/// Opens a native PTY, spawns the allowlisted shell, and starts its actor.
///
/// PTY creation and process spawn happen synchronously so a missing shell or
/// PTY failure is reported as a connection error rather than a phantom session.
pub fn open_til_session(
    config: TilSessionConfig,
    on_close: impl FnOnce(&str, u64, Option<&str>) + Send + 'static,
) -> Result<TilSessionHandle, String> {
    validate_til_shell(&config.shell)?;
    let program = resolve_til_shell(&config.shell)?;

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|error| format!("无法创建本地伪终端: {}", error))?;

    let mut command = CommandBuilder::new(&program);
    command.env("TERM", "xterm-256color");
    command.env("COLORTERM", "truecolor");
    if let Some(home) = local_home_directory() {
        command.cwd(home);
    }

    let child = pair
        .slave
        .spawn_command(command)
        .map_err(|error| format!("无法启动本地 Shell {}: {}", program, error))?;
    drop(pair.slave);

    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|error| format!("无法读取本地终端: {}", error))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|error| format!("无法写入本地终端: {}", error))?;

    let (input_tx, input_rx) = mpsc::sync_channel(TIL_INPUT_QUEUE_LIMIT);
    let handle = TilSessionHandle {
        session_id: config.session_id.clone(),
        generation: config.generation,
        cancel_token: config.cancel_token.clone(),
        input_tx,
    };
    let thread_name = format!("til-{}", config.session_id);
    let runtime = TilRuntime {
        master: pair.master,
        writer,
        child,
        reader,
        input_rx,
    };

    std::thread::Builder::new()
        .name(thread_name)
        .spawn(move || run_til_controller(config, runtime, on_close))
        .map_err(|error| format!("无法启动本地终端线程: {}", error))?;

    Ok(handle)
}

fn run_til_controller(
    config: TilSessionConfig,
    runtime: TilRuntime,
    on_close: impl FnOnce(&str, u64, Option<&str>),
) {
    let TilSessionConfig {
        session_id,
        generation,
        cancel_token,
        sink,
        ring,
        ..
    } = config;
    let TilRuntime {
        master,
        writer,
        mut child,
        mut reader,
        input_rx,
    } = runtime;
    // ConPTY asks the terminal for its cursor position (`ESC[6n`) before it
    // delivers shell output. The reader answers that query; the controller
    // writes user input through the same guarded handle.
    let writer = Arc::new(Mutex::new(writer));

    let reader_error = Arc::new(Mutex::new(None::<String>));
    let (reader_done_tx, reader_done_rx) = mpsc::channel::<()>();
    let reader_error_clone = reader_error.clone();
    let reader_cancel = cancel_token.clone();
    let reader_sink = sink.clone();
    let reader_ring = ring.clone();
    let reader_session = session_id.clone();
    let reader_writer = writer.clone();

    let reader_thread = std::thread::Builder::new()
        .name(format!("til-reader-{}", session_id))
        .spawn(move || {
            let mut sequence: u64 = 0;
            let mut buffer = vec![0u8; TIL_READ_BUFFER_BYTES];
            loop {
                if reader_cancel.load(Ordering::SeqCst) {
                    break;
                }
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        let chunk = &buffer[..read.min(TIL_READ_BUFFER_BYTES)];
                        if chunk.windows(4).any(|window| window == b"\x1b[6n") {
                            if let Ok(mut writer) = reader_writer.lock() {
                                let _ = writer.write_all(b"\x1b[1;1R");
                                let _ = writer.flush();
                            }
                        }
                        reader_ring.append(&reader_session, generation, chunk);
                        sequence = sequence.wrapping_add(1);
                        let event = TerminalOutputEvent {
                            session_id: reader_session.clone(),
                            generation,
                            sequence,
                            kind: TerminalOutputKind::Stdout,
                            data_base64: base64::engine::general_purpose::STANDARD.encode(chunk),
                            text: String::from_utf8_lossy(chunk).to_string(),
                            timestamp_utc: chrono::Utc::now().timestamp(),
                        };
                        let _ = reader_sink.emit_output(&event);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        if let Ok(mut slot) = reader_error_clone.lock() {
                            *slot = Some(crate::security::redaction::sanitize_error_message(
                                &format!("本地终端读取失败: {}", error),
                            ));
                        }
                        break;
                    }
                }
            }
            let _ = reader_done_tx.send(());
        })
        .ok();

    let mut controller_error: Option<String> = None;
    let mut exit_status: Option<portable_pty::ExitStatus> = None;

    loop {
        if cancel_token.load(Ordering::SeqCst) {
            let _ = child.kill();
            break;
        }

        match input_rx.recv_timeout(TIL_POLL_INTERVAL) {
            Ok(TilCommand::Input { bytes }) => {
                let write_result = writer
                    .lock()
                    .map_err(|_| "本地终端写入通道不可用".to_string())
                    .and_then(|mut writer| {
                        writer
                            .write_all(&bytes)
                            .and_then(|_| writer.flush())
                            .map_err(|error| format!("本地终端写入失败: {}", error))
                    });
                if let Err(message) = write_result {
                    controller_error =
                        Some(crate::security::redaction::sanitize_error_message(&message));
                    break;
                }
            }
            Ok(TilCommand::Resize { cols, rows }) => {
                let _ = master.resize(PtySize {
                    rows,
                    cols,
                    pixel_width: 0,
                    pixel_height: 0,
                });
            }
            Ok(TilCommand::Close) => {
                let _ = child.kill();
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                break;
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {}
            Err(error) => {
                controller_error = Some(crate::security::redaction::sanitize_error_message(
                    &format!("本地终端进程状态读取失败: {}", error),
                ));
                break;
            }
        }
    }

    if exit_status.is_none() {
        let _ = child.kill();
    }
    drop(writer);
    drop(master);
    if let Some(handle) = reader_thread {
        // A blocked PTY read must not keep the controller alive forever. If the
        // reader does not finish after the master is dropped, detach it.
        if reader_done_rx.recv_timeout(TIL_READER_JOIN_TIMEOUT).is_ok() {
            let _ = handle.join();
        }
    }

    let reader_failure = reader_error.lock().ok().and_then(|slot| slot.clone());
    let terminal_error = controller_error.or(reader_failure);

    if let Some(message) = &terminal_error {
        let _ = sink.emit_state(&TerminalStateEvent {
            session_id: session_id.clone(),
            generation,
            sequence: 0,
            state: TerminalLifecycleState::Error,
            exit_status: None,
            error_message: Some(message.clone()),
            timestamp_utc: chrono::Utc::now().timestamp(),
        });
        on_close(&session_id, generation, Some(message));
    } else if let Some(status) = exit_status {
        let _ = sink.emit_state(&TerminalStateEvent {
            session_id: session_id.clone(),
            generation,
            sequence: 0,
            state: TerminalLifecycleState::Exit,
            exit_status: Some(status.exit_code()),
            error_message: None,
            timestamp_utc: chrono::Utc::now().timestamp(),
        });
        on_close(&session_id, generation, None);
    } else {
        // User close/cancel: the manager emits the Disconnected state.
        on_close(&session_id, generation, None);
    }
}

fn local_home_directory() -> Option<std::path::PathBuf> {
    let path = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)?;
    path.is_dir().then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::pty::InMemoryEventSink;

    fn wait_for_output(sink: &InMemoryEventSink, needle: &str, deadline: Duration) -> bool {
        let until = std::time::Instant::now() + deadline;
        while std::time::Instant::now() < until {
            if sink
                .output_events()
                .iter()
                .any(|event| event.text.contains(needle))
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn test_local_shell_pty_roundtrip() {
        let sink = Arc::new(InMemoryEventSink::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(Mutex::new(None::<Option<String>>));
        let closed_clone = closed.clone();
        let (selector, probe, expected) = if cfg!(windows) {
            ("cmd", "set /a 6*7", "42")
        } else {
            ("sh", "expr 6 \\* 7", "42")
        };

        let handle = open_til_session(
            TilSessionConfig {
                session_id: "sess-til".to_string(),
                generation: 1,
                shell: selector.to_string(),
                cancel_token: cancel.clone(),
                sink: sink.clone(),
                ring: TerminalOutputStore::new(),
            },
            move |_, _, error| {
                *closed_clone.lock().unwrap() = Some(error.map(|value| value.to_string()));
            },
        )
        .expect("open local pty");

        handle
            .send_input(format!("{}\r\n", probe).into_bytes())
            .expect("send shell input");
        assert!(
            wait_for_output(&sink, expected, Duration::from_secs(10)),
            "local shell did not produce computed output: {:?}",
            sink.output_events()
        );

        handle.send_input(b"exit\r\n".to_vec()).expect("send exit");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while closed.lock().unwrap().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            closed.lock().unwrap().is_some(),
            "local shell did not close after exit"
        );
        assert!(sink
            .state_events()
            .iter()
            .any(|event| event.state == TerminalLifecycleState::Exit));
    }
}
