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
│  - Deny-by-Default Policy Engine (SuggestOnly Enforced)     │
│  - Single-Use OS-Random Nonce Grant Store                   │
│  - Append-Only Tamper-Evident Audit Chain                   │
└──────────────────────────────┬──────────────────────────────┘
                               │ Gated Execution Interface
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                  EXECUTION BOUNDARY (PHASE 1)               │
│  - Phase 1: DemoNoopExecutor (Broker-only simulation)       │
│  - Phase 2+: Gated Native SSH / Process Subsystem           │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Strict Domain Isolation Invariants

### 2.1 Independent Trust Boundaries
1. **AI Providers have no IPC or OS access:** External AI providers connect (in future phases) via outbound TLS only; they receive redacted context chunks and return plaintext suggestions. They have no access to filesystem handles, SSH sockets, or broker internals.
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

## 3. Phase 1 Status & Honest Limitations

1. **No Production Executor:** Phase 1 contains only `DemoNoopExecutor`. It verifies broker invariants and returns `approved for demo only / no executor attached`. No process is executed.
2. **No Real SSH or Network Connections:** The UI displays fictional demo hosts and mock terminal sessions. There is no active network listener or outbound socket.
3. **No Absolute Security Guarantee:** Software-level isolation cannot defend against a compromised kernel, root-level debugging, or compromised OS-level binaries.
4. **Audit Immutability Limitations:** The local append-only hash chain detects in-chain record alteration, link breakage, and event reordering. However, without an external authenticated checkpoint or timestamping authority, local storage cannot prevent tail truncation or full-log replacement.
5. **Future Gated Work:** Real SSH connections, PTY terminal streaming, host-key verification, and secure credential vaulting are explicitly gated for Phase 2+.
