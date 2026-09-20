# Shellaxon development plan

Shellaxon is an AI-assisted remote operations desktop application. The selected stack is Tauri 2, Rust/Tokio, Svelte 5, TypeScript/Vite, and xterm.js.

## Non-negotiable security invariants

1. AI output is untrusted data, never authorization.
2. The model/provider layer has no reference to SSH credentials, an SSH transport, or an execution handle.
3. Every operation is denied unless a local policy explicitly permits its capability and scope.
4. A user confirmation is bound to the exact operation digest, host identity, session, policy revision, expiry, and one-time nonce. Any change invalidates it.
5. Cross-host, privileged, destructive, persistence, identity/credential, firewall, package-management, and file-mutation actions can never inherit approval from another action.
6. Remote output, logs, files, terminal escape sequences, and model responses are all hostile input.
7. Secrets remain in the Rust/native trust boundary and system credential store. They are never persisted in frontend state, ordinary configuration, prompts, telemetry, or logs.
8. Host-key verification is mandatory. Changed keys fail closed; first-use trust must be an explicit user action with a visible fingerprint.
9. Audit records are append-only and tamper-evident, and contain no plaintext secrets.
10. `ConfirmPerOperation` policy mode is enforced: every real execution requires explicit, per-operation human confirmation, with deny-by-default as the fail-closed fallback.

"Automatic execution" is not part of the initial product. It may only be considered later for narrowly typed, reversible, read-only operations after a separate security review.

## Implementation status & delivery phases

### Phase 1 & 2 Core Business Features (Trial-ready scope completed)

- **Native Security Domain & Broker (`src-tauri/src/security/`)**:
  - Strongly typed domain identifiers, proposal constructor validation, length bounds.
  - Deterministic versioned canonical SHA-256 digests (`digest.rs`).
  - Deny-by-default capability engine with risk classification (`policy.rs`, `capability.rs`).
  - Single-use OS-random approval grant generator (`approval.rs`).
  - Append-only SHA-256 tamper-evident audit log with hash-chain integrity verification (`audit.rs`).
  - Strict context secret redactor and byte bounding (`redaction.rs`).

- **Host & Profile Management (`src-tauri/src/hosts/`, `src/components/ConnectionManager.svelte`)**:
  - Full CRUD operations for host profiles; real transport is currently SSH-only. RDP, Serial, and TIL fail closed until dedicated transports are implemented.
  - Validation for port bounds (1..65535), hostnames, protocols, and groups.
  - Live filtering by search keyword, favorite status, and group categorization.
  - Native store with deterministic fixtures and unit test suite.

- **Session Lifecycle & Terminal Control (`src-tauri/src/session/`, `src/components/TerminalPanel.svelte`, `src/components/HostTabBar.svelte`)**:
  - Active session registry with status tracking (`connected`, `connecting`, `error`, `disconnected`).
  - Honest error handling for real uncredentialed hosts (no false-positive connections).
  - Terminal output sanitization (ANSI escape stripping, control character filtering).
  - Terminal buffer bounding (1000 lines) with clear and scroll capabilities.
  - Native command loop with privileged command interception (`[Shellaxon 安全 Broker 拦截]`).
  - Split terminal view with error log monitoring and "解释报错" integration.

- **Settings, OS Secret Store & Redaction Sandbox (`src-tauri/src/settings/`, `src/components/SettingsModal.svelte`)**:
  - User workspace preferences (font size, history lines, max context bytes).
  - Provider API keys are held only in the OS credential store (Windows Credential Manager / macOS Keychain / Linux Secret Service), never in frontend state or on-disk config/JSON.
  - Key masking (`sk-••••`) and honest provider connectivity testing (no fake success without external network/keys).
  - Interactive context redaction sandbox for validating scrubbing rules against sensitive patterns.
  - Live audit chain viewer and integrity verification.

- **AI Diagnostic Engine & Safe Review Gateway (`src-tauri/src/assistant/`, `src/components/AiAssistantPanel.svelte`, `src/components/OperationReviewDialog.svelte`)**:
  - Redaction and truncation of context before dispatching to diagnostic engine.
  - Diagnostic intent recognition (502 Bad Gateway, service inspection, restart) generating native `OperationProposal`s.
  - AI chat interface with checklists, evidence boxes, proposed operation cards, and context management modal.
  - Typed operation review dialog enforcing canonical digest matching, single-use grant validation, and explicit demo execution boundary notices.

- **Auxiliary Tools (`src/components/SftpPanel.svelte`)**:
  - Native SFTP explorer with bounded navigation, preview, guarded mutations, upload/download tickets, and transfer progress.
  - Local (L) port forwarding: a loopback listener relays each accepted connection over an SSH `direct-tcpip` channel. Remote (R) and dynamic/SOCKS (D) forwarding are intentionally not implemented.
  - Process inspector with live search and security review termination triggers.
  - Docker container monitoring with log inspection and restart review triggers.
  - Quick snippet library with terminal insertion and high-risk review modal triggers.
  - Bounded, read-only crontab viewer using the fixed `crontab -l` command.

### Phase 3 — External AI Provider Protocol & Native Credential Integration (Completed)

- **Native Protocol Adapters (`src-tauri/src/assistant/providers/`)**:
  - Strongly typed protocol adapters for DeepSeek, OpenAI, Anthropic, Gemini, and Ollama.
  - Pre-dispatch sensitive context redaction and byte-size limitation (`redact_and_limit_context`).
  - Active network endpoint connectivity probing with TCP socket validation and honest error reporting.
  - Streaming and request cancellation support via `AtomicBool` tokens.

- **Native OS Secret Storage & Durable Settings Persistence (`src-tauri/src/settings/secrets.rs`, `src-tauri/src/storage/`)**:
  - `SecretStore` abstraction with `OsKeyringSecretStore` backed by the operating-system credential store and `InMemorySecretStore` for tests. The legacy XOR vault is refused and removed during migration.
  - API keys and host passwords are strictly segregated from config files and never serialized into JSON or exposed over IPC.
  - Durable persistence manager (`StorageManager`) with schema versioning (`CURRENT_SCHEMA_VERSION = 1`), atomic `.tmp` swap, and corruption recovery (`.corrupted.bak`).
  - Durable persistence for hosts (`hosts.json`), settings (`settings.json`), providers (`providers.json`), and conversation history (`conversations.json`).

### Phase 4 — Production Remote Transport & Guarded Execution (SSH trial scope completed)

- **Native SSH Transport Lifecycle (`src-tauri/src/session/transport.rs`)**:
  - Real TCP connection establishment with configurable timeouts and atomic cancellation checks.
  - Remote SSH-2.0 banner negotiation and protocol identification.
  - Strict known-host verification (`src-tauri/src/session/known_hosts.rs`) with persistent fingerprint pinning in `known_hosts.json`.
  - Fail-closed security on host-key mismatch (`HostKeyMismatch`); explicit user confirmation for first-seen hosts (`FirstTrustRequired`).
  - Multi-method authentication validation (password via the OS credential store, key file verification, SSH agent socket check).
  - Explicit separation between demo sandbox fixtures and real native host transports.

- **Native SFTP Operations & Mutation Review Gating (`src-tauri/src/session/sftp.rs`)**:
  - Path canonicalization with strict traversal prevention.
  - Safe read-only directory listing and file content reading.
  - Mutating remote file operations (`create_file`, `delete_file`, `rename_file`) strictly require an approved, unexpired `ApprovalGrant` with matching capability from the security broker; direct execution without grant fails closed.
  - Production text overwrite remains disabled until atomic replacement and rollback can be proven for the target server.

- **Port Forwarding Lifecycle (`src-tauri/src/session/port_forward.rs`)**:
  - Local (L) forwarding over a real SSH `direct-tcpip` channel, bound to loopback only; remote (R) and dynamic (D) forwarding are intentionally not implemented.
  - Status management (`active`, `paused`), byte counter accounting, and graceful shutdown.

- **Remote Host Tools & Container Operations (`src-tauri/src/session/tools.rs`)**:
  - Host process inspection and Docker container status querying.
  - Native generation of high-risk broker proposals (`kill -9 <pid>`, `docker restart <container>`) requiring explicit human authorization.
  - Interactive terminal channel with window resizing (`resize_terminal`) and bounded circular buffer history.

### External Configuration & Deployment Prerequisites (Ongoing Scope)

- Deployment environments require configuring real remote SSH host credentials in settings or the system keyring.
- External AI provider connectivity requires outbound internet access and valid user API keys.
- Hardware-backed FIDO2/TouchID presence confirmations for critical production mutation grants.
- A disposable real-server end-to-end campaign and the final security scan are required before production-server approval.
- Remote (R) and dynamic/SOCKS (D) SSH port forwarding, and RDP/Serial/TIL transports, remain future work.

## Quality gates

- TypeScript strict mode; no `any` in trust-boundary code.
- Rust forbids unsafe code (`#![forbid(unsafe_code)]`).
- No HTML injection APIs for terminal, log, file, or model content.
- Deterministic unit and integration tests covering:
  - Security broker denial, approval, replay, and expiry.
  - Host CRUD and form validation.
  - Session lifecycle and ANSI escape stripping.
  - Native secret-store key masking and honest provider diagnostics.
  - AI chat prompt generation and operation review dialog invariants.
