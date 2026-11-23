//! Local serial-console transport.
//!
//! Scope
//! -----
//! One explicitly configured serial device per host, opened only when the user
//! starts a session. The transport uses 8 data bits, no parity, one stop bit,
//! and no flow control; the baud rate is part of the persisted host profile.
//!
//! Boundaries
//! ----------
//! * Device paths are validated against an OS-specific allowlist before any
//!   native open call; arbitrary files and raw device namespaces are rejected.
//! * The isolated trial profile disables local hardware access.
//! * All output is bounded through the same event/ring path as SSH PTY output.
//! * Closing the session (or a device error) stops the reader thread and drops
//!   the port; no serial handle survives its session.

use base64::Engine as _;
use serialport::{DataBits, FlowControl, Parity, StopBits};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use crate::hosts::model::{validate_serial_baud_rate, validate_serial_device_path};
use crate::session::output_ring::TerminalOutputStore;
use crate::session::pty::{
    TerminalEventSink, TerminalLifecycleState, TerminalOutputEvent, TerminalOutputKind,
    TerminalStateEvent,
};

/// Maximum bytes accepted for one terminal input submission.
pub const SERIAL_MAX_INPUT_BYTES: usize = 4096;
/// Bounded input queue; full queues are reported instead of growing without bound.
pub const SERIAL_INPUT_QUEUE_LIMIT: usize = 64;
/// Read timeout for the actor loop; also bounds input-command latency.
pub const SERIAL_READ_TIMEOUT_MS: u64 = 50;
/// Per-read buffer; large enough for a burst without unbounded allocation.
pub const SERIAL_READ_BUFFER_BYTES: usize = 8192;

#[derive(Debug)]
pub enum SerialCommand {
    Input { bytes: Vec<u8> },
    Close,
}

/// Bounded control handle to a running serial actor.
#[derive(Clone)]
pub struct SerialSessionHandle {
    pub session_id: String,
    pub generation: u64,
    pub cancel_token: Arc<AtomicBool>,
    input_tx: mpsc::SyncSender<SerialCommand>,
}

impl SerialSessionHandle {
    pub fn send_input(&self, bytes: Vec<u8>) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > SERIAL_MAX_INPUT_BYTES {
            return Err(format!(
                "串口终端输入超过最大限制 ({} 字节)",
                SERIAL_MAX_INPUT_BYTES
            ));
        }
        if self.cancel_token.load(Ordering::SeqCst) {
            return Err("串口会话已被取消".to_string());
        }
        self.input_tx
            .try_send(SerialCommand::Input { bytes })
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    "串口输入队列已满 (Backpressure limit reached)".to_string()
                }
                mpsc::TrySendError::Disconnected(_) => "串口控制通道已关闭".to_string(),
            })
    }

    pub fn close(&self) -> Result<(), String> {
        self.cancel_token.store(true, Ordering::SeqCst);
        let _ = self.input_tx.try_send(SerialCommand::Close);
        Ok(())
    }
}

/// Configuration for one serial session actor.
pub struct SerialSessionConfig {
    pub session_id: String,
    pub generation: u64,
    pub device: String,
    pub baud_rate: u32,
    pub cancel_token: Arc<AtomicBool>,
    pub sink: Arc<dyn TerminalEventSink>,
    pub ring: TerminalOutputStore,
}

/// Opens a serial device and starts its reader/writer thread.
///
/// The port is opened synchronously so a bad path, busy device, or permission
/// error is reported as a connection failure instead of a phantom session.
pub fn open_serial_session(
    config: SerialSessionConfig,
    on_close: impl FnOnce(&str, u64, Option<&str>) + Send + 'static,
) -> Result<SerialSessionHandle, String> {
    validate_serial_device_path(&config.device)?;
    validate_serial_baud_rate(config.baud_rate)?;

    let port = serialport::new(&config.device, config.baud_rate)
        .data_bits(DataBits::Eight)
        .parity(Parity::None)
        .stop_bits(StopBits::One)
        .flow_control(FlowControl::None)
        .timeout(Duration::from_millis(SERIAL_READ_TIMEOUT_MS))
        .open()
        .map_err(|error| {
            crate::security::redaction::sanitize_error_message(&format!(
                "无法打开串口设备 {}: {}",
                config.device, error
            ))
        })?;

    let (input_tx, input_rx) = mpsc::sync_channel(SERIAL_INPUT_QUEUE_LIMIT);
    let handle = SerialSessionHandle {
        session_id: config.session_id.clone(),
        generation: config.generation,
        cancel_token: config.cancel_token.clone(),
        input_tx,
    };
    let thread_name = format!("serial-{}", config.session_id);

    std::thread::Builder::new()
        .name(thread_name)
        .spawn(move || {
            run_serial_actor(config, port, input_rx, on_close);
        })
        .map_err(|error| format!("无法启动串口会话线程: {}", error))?;

    Ok(handle)
}

/// Actor loop: drains bounded input commands and reads device bytes.
pub(crate) fn run_serial_actor<T: Read + Write>(
    config: SerialSessionConfig,
    mut device: T,
    input_rx: mpsc::Receiver<SerialCommand>,
    on_close: impl FnOnce(&str, u64, Option<&str>),
) {
    let SerialSessionConfig {
        session_id,
        generation,
        cancel_token,
        sink,
        ring,
        ..
    } = config;
    let mut sequence: u64 = 0;
    let mut terminal_error: Option<String> = None;
    let mut buffer = vec![0u8; SERIAL_READ_BUFFER_BYTES];

    'actor: loop {
        if cancel_token.load(Ordering::SeqCst) {
            break;
        }

        loop {
            match input_rx.try_recv() {
                Ok(SerialCommand::Input { bytes }) => {
                    if let Err(error) = device.write_all(&bytes).and_then(|_| device.flush()) {
                        terminal_error = Some(crate::security::redaction::sanitize_error_message(
                            &format!("串口写入失败: {}", error),
                        ));
                        break 'actor;
                    }
                }
                Ok(SerialCommand::Close) => break 'actor,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break 'actor,
            }
        }

        match device.read(&mut buffer) {
            Ok(0) => std::thread::sleep(Duration::from_millis(10)),
            Ok(read) => {
                let chunk = &buffer[..read.min(SERIAL_READ_BUFFER_BYTES)];
                ring.append(&session_id, generation, chunk);
                sequence = sequence.wrapping_add(1);
                let event = TerminalOutputEvent {
                    session_id: session_id.clone(),
                    generation,
                    sequence,
                    kind: TerminalOutputKind::Stdout,
                    data_base64: base64::engine::general_purpose::STANDARD.encode(chunk),
                    text: String::from_utf8_lossy(chunk).to_string(),
                    timestamp_utc: chrono::Utc::now().timestamp(),
                };
                let _ = sink.emit_output(&event);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                terminal_error = Some(crate::security::redaction::sanitize_error_message(
                    &format!("串口读取失败: {}", error),
                ));
                break;
            }
        }
    }

    if let Some(message) = &terminal_error {
        let _ = sink.emit_state(&TerminalStateEvent {
            session_id: session_id.clone(),
            generation,
            sequence,
            state: TerminalLifecycleState::Error,
            exit_status: None,
            error_message: Some(message.clone()),
            timestamp_utc: chrono::Utc::now().timestamp(),
        });
    }

    on_close(&session_id, generation, terminal_error.as_deref());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::pty::InMemoryEventSink;
    use std::net::TcpListener;

    #[test]
    fn test_actor_relays_bytes_in_both_directions() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fixture");
        let address = listener.local_addr().unwrap();
        let mut peer = std::net::TcpStream::connect(address).expect("connect fixture");
        let (device, _) = listener.accept().expect("accept fixture");
        device
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set fixture timeout");

        let (input_tx, input_rx) = mpsc::sync_channel(SERIAL_INPUT_QUEUE_LIMIT);
        let cancel = Arc::new(AtomicBool::new(false));
        let sink = Arc::new(InMemoryEventSink::new());
        let ring = TerminalOutputStore::new();
        let closed = Arc::new(std::sync::Mutex::new(None::<(u64, Option<String>)>));
        let closed_clone = closed.clone();

        let actor = std::thread::spawn({
            let sink = sink.clone();
            let ring = ring.clone();
            let cancel = cancel.clone();
            move || {
                run_serial_actor(
                    SerialSessionConfig {
                        session_id: "sess-serial".to_string(),
                        generation: 1,
                        device: String::new(),
                        baud_rate: 115_200,
                        cancel_token: cancel,
                        sink,
                        ring,
                    },
                    device,
                    input_rx,
                    move |sid, generation, error| {
                        assert_eq!(sid, "sess-serial");
                        *closed_clone.lock().unwrap() =
                            Some((generation, error.map(|value| value.to_string())));
                    },
                )
            }
        });

        peer.write_all(b"boot\r\n").expect("write device output");
        peer.flush().expect("flush device output");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while sink.output_events().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = sink.output_events();
        assert_eq!(output.len(), 1);
        assert_eq!(output[0].text, "boot\r\n");
        assert_eq!(output[0].generation, 1);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&output[0].data_base64)
                .unwrap(),
            b"boot\r\n"
        );

        input_tx
            .send(SerialCommand::Input {
                bytes: b"help\r".to_vec(),
            })
            .expect("send input");
        let mut received = [0u8; 16];
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set peer timeout");
        let n = peer.read(&mut received).expect("read serial input");
        assert_eq!(&received[..n], b"help\r");

        input_tx.send(SerialCommand::Close).expect("send close");
        actor.join().expect("join actor");
        assert_eq!(closed.lock().unwrap().as_ref().unwrap().0, 1);
        assert!(closed.lock().unwrap().as_ref().unwrap().1.is_none());
        assert!(
            ring.excerpt("sess-serial", 10)
                .unwrap()
                .0
                .starts_with("boot"),
            "ring retains normalized output"
        );
    }

    #[test]
    fn test_actor_reports_read_failure() {
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "device unplugged",
                ))
            }
        }
        impl Write for FailingReader {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (_input_tx, input_rx) = mpsc::sync_channel(SERIAL_INPUT_QUEUE_LIMIT);
        let sink = Arc::new(InMemoryEventSink::new());
        let closed = Arc::new(std::sync::Mutex::new(None::<Option<String>>));
        let closed_clone = closed.clone();

        run_serial_actor(
            SerialSessionConfig {
                session_id: "sess-serial-fail".to_string(),
                generation: 2,
                device: String::new(),
                baud_rate: 115_200,
                cancel_token: Arc::new(AtomicBool::new(false)),
                sink: sink.clone(),
                ring: TerminalOutputStore::new(),
            },
            FailingReader,
            input_rx,
            move |_, _, error| {
                *closed_clone.lock().unwrap() = Some(error.map(|value| value.to_string()));
            },
        );

        let states = sink.state_events();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].generation, 2);
        assert_eq!(states[0].state, TerminalLifecycleState::Error);
        assert!(states[0]
            .error_message
            .as_deref()
            .unwrap()
            .contains("串口读取失败"));
        assert!(closed.lock().unwrap().as_ref().unwrap().is_some());
    }
}
