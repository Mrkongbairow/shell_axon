//! Session, terminal, transport, SFTP, and remote tools module.

pub mod agent;
pub mod known_hosts;
pub mod manager;
pub mod model;
pub mod output_ring;
pub mod port_forward;
pub(crate) mod port_forward_store;
pub mod pty;
pub mod rdp;
pub mod rdp_cert;
pub mod serial;
pub mod sftp;
pub(crate) mod sftp_atomic;
pub(crate) mod sftp_atomic_runtime;
pub(crate) mod sftp_text_revision;
pub(crate) mod socks5;
pub(crate) mod socks5_io;
pub mod til;
pub mod tools;
pub mod transport;

pub use known_hosts::{HostKeyVerificationResult, KnownHostEntry, KnownHostsStore};
pub use manager::{sanitize_terminal_output, SessionManager, MAX_TERMINAL_BUFFER_LINES};
pub use model::{
    HostKeyChallengeState, HostKeyChallengeSummary, PendingHostKeyChallenge, SessionInfo,
    SessionStatus, TerminalLine, TerminalLineType, TerminalOutputChunk,
};
pub use output_ring::{
    normalize_terminal_chunk, TerminalOutputRing, MAX_CONTEXT_BYTES, MAX_CONTEXT_LINES,
    MAX_CONTEXT_LINE_CHARS,
};
pub use port_forward::{ForwardStatus, PortForwardManager, PortForwardRule, PortForwardType};
pub use pty::{
    InMemoryEventSink, PtyCommand, PtySessionHandle, TerminalEventSink, TerminalLifecycleState,
    TerminalOutputEvent, TerminalOutputKind, TerminalStateEvent, DEFAULT_TERMINAL_TYPE,
    EVENT_TERMINAL_OUTPUT, EVENT_TERMINAL_STATE, MAX_TERMINAL_CHUNK_BYTES, MAX_TERMINAL_COLS,
    MAX_TERMINAL_ROWS, MIN_TERMINAL_COLS, MIN_TERMINAL_ROWS, PTY_COMMAND_QUEUE_LIMIT,
};
pub use serial::{SerialSessionHandle, SERIAL_INPUT_QUEUE_LIMIT, SERIAL_MAX_INPUT_BYTES};
pub use sftp::{SftpEntry, SftpManager};
pub use til::{TilSessionHandle, TIL_INPUT_QUEUE_LIMIT, TIL_MAX_INPUT_BYTES};
pub use transport::{
    ConnectionAttemptOutcome, SshTransportHandler, TransportConfig, TransportError,
};
