# Shellaxon

Shellaxon is an AI-assisted remote operations desktop application built with Tauri 2, Rust, Svelte 5, and TypeScript.

---

## Architecture & Security Invariants

1. **AI Output Is Untrusted Data:** AI responses never possess execution authority. All mutating operations must be structured into native `OperationProposal`s and submitted to the Rust `SecurityBroker`.
2. **Deterministic Canonical SHA-256 Digest:** User confirmation is bound to a cryptographic SHA-256 digest calculated from length-prefixed canonical representations of host, session, capability, command, and policy revision. Any parameter alteration invalidates the digest.
3. **Single-Use Approval Grants:** Approvals generate an OS-random cryptographic nonce with strict TTL expiry. Grants are consumable once and cannot be replayed or inherited.
4. **Deny-by-Default Policy & Enforced `ConfirmPerOperation` Mode:** The application runs under `ConfirmPerOperation` mode, so every real execution requires explicit, per-operation human confirmation. No direct or automated background executions are permitted; the fail-closed `SuggestOnly` policy remains the deny-by-default fallback.
5. **Native Secret Isolation:** Passwords and API keys are held only in the native Rust layer, persisted through the operating system credential store (Windows Credential Manager / macOS Keychain / Linux Secret Service) and never serialized into config files or JSON, leaked to frontend state, or passed into prompts. Keys are rendered masked (`sk-••••`).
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
    ├── Settings Store & OS Secret Store (`src-tauri/src/settings/store.rs`, `secrets.rs`)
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
- **AI Assistant Chat & Operation Review**: Diagnostic assistant that only proposes operations (it holds no execution authority) with checklists, evidence boxes, proposed operation cards, and native `OperationReviewDialog` approval workflow.
- **Settings, Native OS Secret Store & Redaction Sandbox**: User preferences, AI provider management with native key masking, interactive regex redaction tester, and audit hash chain verification.
- **DevOps Auxiliary Tools**: Process inspection with safe termination review, Docker status/logs/restart review, reusable command snippets, and a bounded read-only `crontab -l` viewer. Local (L) port forwarding is implemented: it binds a loopback listener and relays each accepted connection over an SSH `direct-tcpip` channel. Remote (R) and dynamic/SOCKS (D) forwarding are intentionally not implemented, pending their own security designs.

### Trial boundary

The application is suitable for the built-in Demo workflow and for supervised trials against a disposable SSH test host. Real SSH terminal, host-key trust, read-only SFTP, guarded SFTP mutations/transfers, AI provider configuration/chat, process inspection, Docker tools, read-only Cron inspection, and local (L) SSH port forwarding are wired to the native backend.

It is not yet approved for an irreplaceable production server. The containerized disposable-server end-to-end campaign is complete (`tests/e2e/run.sh`); acceptance against an operator-owned, non-disposable server and the final security scan remain outstanding. Production SFTP text overwrite remains fail-closed because atomic rollback cannot yet be guaranteed, and remote (R) / dynamic (D) SSH port forwarding plus RDP/Serial/TIL transports are not implemented (local (L) forwarding is implemented).

---

## Testing & Quality Assurance

### Frontend Test Suite (Vitest + JSDOM)

- `src/__tests__/operationReviewDialog.test.ts`: Tests review modal interaction, cancel triggers, demo boundary enforcement, and no-execution invariants.
- `src/__tests__/hostManagement.test.ts`: Tests host list rendering, live search filtering, favorite toggling, and add host form validation.
- `src/__tests__/settingsModal.test.ts`: Tests tab navigation, security policy display, provider key masking, honest test feedback, and audit chain verification.
- `src/__tests__/terminalAndSessions.test.ts`: Tests terminal input loop, broker command interception, log viewer "解释报错" triggers, and tab bar session indicators.
- `src/__tests__/aiAssistant.test.ts`: Tests chat submission, checklist rendering, operation card actions, and context redaction preview modal.
- `src/__tests__/aiPromptReveal.test.ts`: Tests that both AI prompt entry points (the top search box and the terminal's "生成命令" box) still submit when the assistant panel is hidden — regression coverage for a silent prompt-drop defect.
- `src/__tests__/sftpAndTools.test.ts`: Tests SFTP directory navigation, audit reading, port forwarding, process inspection, docker container actions, and command snippet execution.
- `src/__tests__/sessionLifecycle.test.ts`: Tests workspace session lifecycle and demo-content isolation.
- `src/__tests__/realPtyAndXterm.test.ts`: Tests the terminal adapter, Tauri event-bridge payload validation, real SSH streaming, and multi-session tab isolation.
- `src/__tests__/layoutControls.test.ts`: Tests top-bar workspace layout controls and layout persistence.
- `src/__tests__/layoutDefaultsParity.test.ts`: Tests that the native default layout (`settings/layout.rs`), `DEFAULT_WORKSPACE_LAYOUT`, and `App.svelte`'s first-paint state agree, so the workspace does not expand then collapse on startup.
- `src/__tests__/providerStatus.test.ts`: Tests the provider status five-state model — no provider reads as connected until a real connection test has succeeded.
- `src/__tests__/sidebarNavigation.test.ts`: Tests that sidebar navigation restores the host list after the panel is collapsed.
- `src/__tests__/trustedUserActionHardening.test.ts`: Tests frontend trusted user-action hardening (the legacy `trustHostKey` API is absent, snippets only prefill, and no demo session is substituted when none is active).
- `src/__tests__/tauriClientHostPayload.test.ts`: Tests the native IPC payload for saving a host (aliased Rust field names sent exactly once).

### Backend Rust Test Suite (`cargo test`)

- `src-tauri/src/security/tests.rs`: Tests broker proposal creation, digest hashing, expiry, replay rejection, policy evaluation, and audit chaining.
- `src-tauri/src/hosts/store.rs`: Tests host profile validation and store CRUD operations.
- `src-tauri/src/session/manager.rs`: Tests ANSI escape sequence sanitization, demo vs real uncredentialed host handling, and terminal command broker interception.
- `src-tauri/src/settings/store.rs`: Tests settings validation, native key masking, and provider testing.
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
        ├── settings/                          # App settings & OS secret store
        └── assistant/                         # AI diagnostic engine & proposal generator
```

---

## License

Apache-2.0
