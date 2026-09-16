//! Session, terminal, transport, SFTP, and remote tools module.

pub mod known_hosts;
pub mod manager;
pub mod model;
pub mod port_forward;
pub mod pty;
pub mod sftp;
pub mod tools;
pub mod transport;

pub use known_hosts::{HostKeyVerificationResult, KnownHostsStore};
pub use manager::{sanitize_terminal_output, SessionManager, MAX_TERMINAL_BUFFER_LINES};
pub use model::{
    HostKeyChallengeState, HostKeyChallengeSummary, PendingHostKeyChallenge, SessionInfo,
    SessionStatus, TerminalLine, TerminalLineType, TerminalOutputChunk,
};
pub use port_forward::{ForwardStatus, PortForwardManager, PortForwardRule, PortForwardType};
pub use pty::{
    InMemoryEventSink, PtyCommand, PtySessionHandle, TerminalEventSink, TerminalLifecycleState,
    TerminalOutputEvent, TerminalOutputKind, TerminalStateEvent, DEFAULT_TERMINAL_TYPE,
    EVENT_TERMINAL_OUTPUT, EVENT_TERMINAL_STATE, MAX_TERMINAL_CHUNK_BYTES, MAX_TERMINAL_COLS,
    MAX_TERMINAL_ROWS, MIN_TERMINAL_COLS, MIN_TERMINAL_ROWS, PTY_COMMAND_QUEUE_LIMIT,
};
pub use sftp::{SftpEntry, SftpManager};
pub use transport::{
    ConnectionAttemptOutcome, SshTransportHandler, TransportConfig, TransportError,
};
