# AI & Execution Isolation Architecture

## 1. Architectural Philosophy: AI as Untrusted Advisor

In Shellaxon, **AI models are never given direct execution privileges**. All suggestions originating from an AI assistant—whether from a local model, an OpenAI-compatible gateway, or a hosted API—are classified strictly as **untrusted data**.

```
┌─────────────────────────────────────────────────────────────┐
│                 UNTRUSTED AI SUGGESTION ZONE                │
│  - Model Responses                                          │
│  - Tool / Function Invocations                              │
│  - Diagnostics & Remediation Scripts                        │
└──────────────────────────────┬──────────────────────────────┘
                               │ Literal text proposal
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                 FRONTEND PRESENTATION LAYER                 │
│  - Svelte 5 Responsive Workspace                           │
│  - Review Dialog (Explicit human inspection)                │
│  - Visual Preview Mode (nativeBrokerVerified: false)        │
└──────────────────────────────┬──────────────────────────────┘
                               │ Closed IPC Call (No replacement fields)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                 NATIVE RUST SECURITY BROKER                 │
│  - #![forbid(unsafe_code)]                                  │
│  - Strongly Typed Deserialization                           │
│  - Length-Prefixed Canonical Digest Engine (SHA-256)        │
│  - Deny-by-Default Policy Engine (ConfirmPerOperation)      │
│  - Single-Use OS-Random Nonce Grant Store                   │
│  - Append-Only Tamper-Evident Audit Chain                   │
└──────────────────────────────┬──────────────────────────────┘
                               │ Gated Execution Interface
                               ▼
┌─────────────────────────────────────────────────────────────┐
│             GATED EXECUTION BOUNDARY (PHASE 4)              │
│  - Real SSH / PTY / SFTP / local port forwards (grant-gated)│
│  - DemoNoopExecutor (demo session only; executes nothing)   │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Strict Domain Isolation Invariants

### 2.1 Independent Trust Boundaries
1. **AI Providers have no IPC or OS access:** External AI providers connect via outbound TLS only (implemented in `src-tauri/src/assistant/providers/`); they receive redacted context chunks and return plaintext suggestions. They have no access to filesystem handles, SSH sockets, or broker internals.
2. **The Frontend cannot manufacture approvals:** The webview frontend is treated as untrusted presentation code. It cannot generate valid approval grants, cannot forge proposal digests, and cannot substitute target hosts or commands during confirmation.
3. **The Broker is the sole gatekeeper:** The Rust `SecurityBroker` evaluates policy rules independently of UI state, binds approvals to cryptographic digests, and tracks nonce consumption.

### 2.2 IPC Parameter Non-Confusion
To eliminate approval-confusion vulnerabilities:
- `evaluate_demo_proposal` accepts only a closed enum identifier (`DemoOperation::StartAppService`). All proposal details are populated on the native side from immutable constants.
- The evaluated proposal is stored directly in the broker's pending proposal store (bounded at 128 proposals with automatic expiry pruning).
- `approve_demo_proposal` accepts only `proposal_id`, `digest`, and `user_confirmed`. It does not accept replacement host, session, or command strings from the caller.
- The broker validates the caller's digest against the stored proposal's recomputed digest using exact equality before granting an approval.

### 2.3 Single-Use Approval Grants & Nonce Confidentiality
- Every approval grant is generated with an OS-backed random nonce (UUID v4 / getrandom CSPRNG).
- Grants are strictly single-use and tied to a single execution. Upon validation, the grant is marked consumed, removed from active grants, and its hashed nonce added to a bounded replay tombstone store.
- Nonce values are internal to the broker: they are never serialized, never returned over IPC, never logged in audit events, and redacted from `Debug` representations.

### 2.4 Future Executor Typed-Operation Contract Invariant
Future executor contracts (such as Phase 2+ gated SSH and process engines) **must consume typed operation data exclusively** (`Capability` enum and its structured parameters), and **must never execute the human-readable display preview string as a shell script**.
- The display preview string derived via `Capability::display_preview()` exists solely for human inspection in the frontend review dialog and deterministic canonical digest hashing.
- Passing the preview string to a shell interpreter (e.g. `/bin/sh -c <preview>`) reintroduces shell-injection and confused-deputy attack surfaces.
- Executors must invoke direct system APIs, typed remote RPCs, or structured parameter arrays without shell interpretation.

---

## 3. Current Status & Honest Limitations

The gated execution boundary described above is **implemented**, not aspirational. What
exists today:

- **Real SSH transport** (`src-tauri/src/session/transport.rs`): host-key verification
  against a pinned fingerprint, PTY channels, and bounded remote execution
  (`exec_bounded`, guarded by host, disconnection, cancellation and session generation).
- **Real PTY streaming** (`src-tauri/src/session/pty.rs`): a per-session actor owning the
  russh channel, with a bounded output ring.
- **Guarded SFTP** (`src-tauri/src/session/sftp.rs`): list, read, mkdir, rename, delete,
  upload and download, with atomic no-replace commits and `.part` staging.
- **Local (L) port forwarding** (`src-tauri/src/session/port_forward.rs`): a loopback
  listener relays each accepted connection over an SSH `direct-tcpip` channel.
- **Dynamic (D) SOCKS5 forwarding**: a loopback-only CONNECT/no-auth proxy; the client
  chooses each target and the rule is host-bound.
- **Remote (R) forwarding**: the SSH server listens on its loopback and calls back to a
  local `127.0.0.1` target; the bind address is fixed natively and the target is
  loopback-validated. See `docs/security/remote-forward-threat-design.md`.
- **Restricted RDP viewer** (`src-tauri/src/session/rdp*.rs`): direct NLA-only desktop
  over a pinned certificate. It has no `OperationProposal` path, no terminal text input,
  and is excluded from AI log context; clipboard/audio/drive redirection is not attached.
- **Host-key pinning** (`src-tauri/src/session/known_hosts.rs`): first trust is an explicit
  user act; a changed key is refused by default.
- **Credential vaulting** (`src-tauri/src/settings/secrets.rs`): the OS credential store
  (Windows Credential Manager / macOS Keychain / Linux Secret Service).
- `DemoNoopExecutor` still exists, but only for demo sessions; it executes nothing.

Honest limitations:

1. **No Absolute Security Guarantee:** Software-level isolation cannot defend against a compromised kernel, root-level debugging, or compromised OS-level binaries.
2. **Audit Immutability Limitations:** The local append-only hash chain detects in-chain record alteration, link breakage, and event reordering. However, without an external authenticated checkpoint or timestamping authority, local storage cannot prevent tail truncation or full-log replacement.
3. **Real-infrastructure acceptance has not been performed.** The SSH, PTY and SFTP guarantees above rest on unit tests over fakes plus an automated Docker-based end-to-end suite (`src-tauri/tests/e2e_docker.rs`, run via `tests/e2e/run.sh`). No run against an operator's own irreplaceable server has been carried out.
4. **Not yet implemented:** hardware-backed key storage, and code signing / notarization of the shipped installers.
