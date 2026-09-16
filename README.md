# Shellaxon

Shellaxon is an AI-assisted remote operations desktop application built with Tauri 2, Rust, Svelte 5, and TypeScript.

---

## Architecture & Security Invariants

1. **AI Output Is Untrusted Data:** AI responses never possess execution authority. All mutating operations must be structured into native `OperationProposal`s and submitted to the Rust `SecurityBroker`.
2. **Deterministic Canonical SHA-256 Digest:** User confirmation is bound to a cryptographic SHA-256 digest calculated from length-prefixed canonical representations of host, session, capability, command, and policy revision. Any parameter alteration invalidates the digest.
3. **Single-Use Approval Grants:** Approvals generate an OS-random cryptographic nonce with strict TTL expiry. Grants are consumable once and cannot be replayed or inherited.
4. **Deny-by-Default Policy & Enforced `SuggestOnly` Mode:** The application operates under `SuggestOnly` mode. No direct or automated background executions are permitted. Real mutating operations require explicit human confirmation.
5. **Native Secret Isolation:** Passwords and API keys reside exclusively in the Rust native memory layer (`key_vault`) and are never written to disk unencrypted, leaked to frontend state, or passed into prompts. Keys are rendered masked (`sk-••••`).
6. **Honest Connection & AI Boundaries:** When external network connectivity, servers, or API keys are unavailable, the application provides authentic diagnostic feedback and error states. It strictly avoids fabricating successful remote sessions or mock network successes.
7. **Tamper-Evident Append-Only Audit Log:** Audit events form a SHA-256 hash chain that can be verified on demand to detect intermediate deletion or alteration.

---

## Workspace Architecture

```
Frontend (Svelte 5 + TypeScript + Vite)
    │
    │ Tauri IPC (Restricted `core:default` permissions, strict CSP)
    ▼
Tauri Native API Layer (`src-tauri/src/api.rs`)
    ├── Host Store (`src-tauri/src/hosts/store.rs`)
    ├── Session Manager (`src-tauri/src/session/manager.rs`)
    ├── Settings & Key Vault (`src-tauri/src/settings/store.rs`)
    ├── Diagnostic Engine (`src-tauri/src/assistant/engine.rs`)
    └── Rust Security Broker (`src-tauri/src/security/broker.rs`)
        ├── Typed Capabilities (`capability.rs`)
        ├── Canonical Digests (`digest.rs`)
        ├── Policy Engine (`policy.rs`)
        ├── Single-Use Grants (`approval.rs`)
        ├── Context Redactor (`redaction.rs`)
        └── Tamper-Evident Audit Log (`audit.rs`)
```

---

## Current Trial Capabilities

- **Host & Profile Management**: Add, edit, delete, group, search, and star SSH host profiles. RDP, Serial, and TIL are visible future protocol choices but real transports are deliberately disabled.
- **Session & Terminal Control**: Multi-tab session strip with connection status indicators, reconnect triggers, ANSI-escaped terminal output, buffer truncation, and command line execution loop with security broker command interception.
- **Error Log Monitoring & AI Diagnostic Integration**: Split pane with live log viewer, "解释报错" shortcut, and context-aware chat diagnosis.
- **AI Assistant Chat & Operation Review**: SuggestOnly diagnostic assistant with checklists, evidence boxes, proposed operation cards, and native `OperationReviewDialog` approval workflow.
- **Settings, Native Key Vault & Redaction Sandbox**: User preferences, AI provider management with native key masking, interactive regex redaction tester, and audit hash chain verification.
- **DevOps Auxiliary Tools**: Process inspection with safe termination review, Docker status/logs/restart review, reusable command snippets, and a bounded read-only `crontab -l` viewer. Port forwarding is experimental and currently validates/binds a local loopback listener only; it does not relay traffic through SSH.

### Trial boundary

The application is suitable for the built-in Demo workflow and for supervised trials against a disposable SSH test host. Real SSH terminal, host-key trust, read-only SFTP, guarded SFTP mutations/transfers, AI provider configuration/chat, process inspection, Docker tools, and read-only Cron inspection are wired to the native backend.

It is not yet approved for an irreplaceable production server. Before that milestone, the project still needs a disposable-server end-to-end campaign and the final security scan. Production SFTP text overwrite remains fail-closed because atomic rollback cannot yet be guaranteed, and real SSH port forwarding plus RDP/Serial/TIL transports are not implemented.

---

## Testing & Quality Assurance

### Frontend Test Suite (Vitest + JSDOM)

- `src/__tests__/operationReviewDialog.test.ts`: Tests review modal interaction, cancel triggers, demo boundary enforcement, and no-execution invariants.
- `src/__tests__/hostManagement.test.ts`: Tests host list rendering, live search filtering, favorite toggling, and add host form validation.
- `src/__tests__/settingsModal.test.ts`: Tests tab navigation, security policy display, provider key masking, honest test feedback, and audit chain verification.
- `src/__tests__/terminalAndSessions.test.ts`: Tests terminal input loop, broker command interception, log viewer "解释报错" triggers, and tab bar session indicators.
- `src/__tests__/aiAssistant.test.ts`: Tests chat submission, checklist rendering, operation card actions, and context redaction preview modal.
- `src/__tests__/sftpAndTools.test.ts`: Tests SFTP directory navigation, audit reading, port forwarding, process inspection, docker container actions, and command snippet execution.

### Backend Rust Test Suite (`cargo test`)

- `src-tauri/src/security/tests.rs`: Tests broker proposal creation, digest hashing, expiry, replay rejection, policy evaluation, and audit chaining.
- `src-tauri/src/hosts/store.rs`: Tests host profile validation and store CRUD operations.
- `src-tauri/src/session/manager.rs`: Tests ANSI escape sequence sanitization, demo vs real uncredentialed host handling, and terminal command broker interception.
- `src-tauri/src/settings/store.rs`: Tests settings validation, native key vault masking, and provider testing.
- `src-tauri/src/assistant/engine.rs`: Tests context redaction and diagnostic engine proposal generation.
- `src-tauri/src/api.rs`: Tests Tauri application state initialization and context redaction preview command boundaries.

---

## Repository Structure

```
shell_axon/
├── docs/
│   ├── DEVELOPMENT_PLAN.md                     # Multi-phase development roadmap
│   ├── architecture/
│   │   └── ai-execution-isolation.md          # AI provider vs Broker isolation model
│   └── security/
│       └── threat-model.md                     # Security threat model & invariants
├── src/
│   ├── components/                             # Svelte 5 UI components
│   │   ├── AiAssistantPanel.svelte            # AI chat, checklists & proposal cards
│   │   ├── ConnectionManager.svelte           # Host list, search, modal form & groups
│   │   ├── HostTabBar.svelte                  # Tab strip with live session status dots
│   │   ├── OperationReviewDialog.svelte       # Typed security review & approval modal
│   │   ├── SettingsModal.svelte               # Security policies, providers, redaction sandbox, audit
│   │   ├── SftpPanel.svelte                   # SFTP, port forwarding, processes, docker, snippets
│   │   ├── SidebarNav.svelte                  # Main sidebar navigation
│   │   ├── TerminalPanel.svelte               # Terminal emulator & log viewer
│   │   └── TopBar.svelte                      # Top app header with settings trigger
│   ├── data/
│   │   └── demoWorkspace.ts                   # Standard default fixtures & mock data
│   ├── services/
│   │   └── tauriClient.ts                     # Dual-mode Tauri 2 IPC client & browser preview fallback
│   ├── types/
│   │   ├── security.ts                        # Security broker types & contracts
│   │   └── workspace.ts                       # Host, session, terminal & AI types
│   ├── App.svelte                             # Workspace root layout and reactive coordinator
│   ├── main.ts                                # Application bootstrap
│   └── __tests__/                             # Vitest comprehensive frontend test suites
└── src-tauri/
    ├── Cargo.toml                             # Rust dependencies & metadata
    ├── tauri.conf.json                        # Tauri 2 configuration & CSP
    └── src/
        ├── lib.rs                             # App initialization (#![forbid(unsafe_code)])
        ├── main.rs                            # Windows subsystem entry
        ├── api.rs                             # Safe Tauri IPC command handlers
        ├── security/                          # Security policy broker & audit engine
        ├── hosts/                             # Host profile data store & models
        ├── session/                           # Terminal sessions & ANSI sanitization
        ├── settings/                          # App settings & native secret vault
        └── assistant/                         # AI diagnostic engine & proposal generator
```

---

## License

Apache-2.0
