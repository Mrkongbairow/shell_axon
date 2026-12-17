# Shellaxon

Shellaxon is an AI-assisted remote operations desktop application built with Tauri 2, Rust, Svelte 5, and TypeScript. It combines a real SSH terminal, SFTP, guarded host tools, local port forwarding, and an AI diagnostic assistant whose output never carries execution authority.

Shellaxon is still in trial use for now. It's meant for trying the built-in Demo workflow, or for supervised tests on an SSH host you can throw away — not for a production server you can't afford to lose.

The AI can suggest what to run, but it can't run anything on its own. Anything real has to be confirmed by a person, one operation at a time, in the native review flow. Passwords and API keys stay in the native Rust layer and your OS credential store.

Built with Tauri 2, Rust, Svelte 5, and TypeScript. Apache-2.0 licensed.

---

## Architecture & Security Invariants

1. **AI Output Is Untrusted Data:** AI responses never possess execution authority. All mutating operations must be structured into native `OperationProposal`s and submitted to the Rust `SecurityBroker`.
2. **Deterministic Canonical SHA-256 Digest:** User confirmation is bound to a cryptographic SHA-256 digest calculated from length-prefixed canonical representations of host, session, capability, command, and policy revision. Any parameter alteration invalidates the digest.
3. **Single-Use Approval Grants:** Approvals generate an OS-random cryptographic nonce with strict TTL expiry. Grants are consumable once and cannot be replayed or inherited.
4. **Deny-by-Default Policy & Enforced `ConfirmPerOperation` Mode:** Every real execution requires explicit, per-operation human confirmation. No direct or automated background executions are permitted; the fail-closed `SuggestOnly` policy remains the deny-by-default fallback.
5. **Credential storage.** Forms accept new secrets and send them to the native credential store. Reopening a form retrieves availability flags and the configured key path. The application keeps stored secrets out of host configuration exports. Isolated trials use an in-memory store.
6. **Honest Connection & AI Boundaries:** When external network connectivity, servers, or API keys are unavailable, the application provides authentic diagnostic feedback and error states. It never fabricates successful remote sessions or mock network successes.
7. **Tamper-Evident Append-Only Audit Log:** Audit events form a SHA-256 hash chain that can be verified on demand to detect intermediate deletion or alteration.
8. **Host-Key Verification Is Mandatory:** Changed keys fail closed; first-use trust is an explicit user action with a visible fingerprint.

---

## Workspace Architecture

```
Frontend (Svelte 5 + TypeScript + Vite + xterm.js)
    │
    │ Tauri IPC (restricted core permissions, strict CSP)
    ▼
Tauri Native API Layer (`src-tauri/src/api.rs` + `src-tauri/src/api/`)
    ├── Hosts, groups, recency, jump links (`hosts/`, `settings/`)
    ├── Named workspace layout catalog (`settings/workspaces.rs`)
    ├── Session Manager / PTY / SSH transport (`session/`)
    │     ├── OpenSSH Agent auth (`session/agent.rs`)
    │     ├── Local serial console (`session/serial.rs`)
    │     ├── TIL local terminal (`session/til.rs`)
    │     ├── Direct RDP viewer + certificate pins (`session/rdp*.rs`)
    │     ├── Real SFTP + transfer tickets (`session/sftp.rs`)
    │     ├── Revision-bound atomic SFTP save (`session/sftp_atomic*`)
    │     ├── Local / dynamic / remote port forwarding (`session/port_forward.rs`)
    │     └── Dynamic SOCKS5 forwarding (`session/socks5*.rs`)
    ├── Settings & OS secret store (`settings/`)
    ├── Diagnostic engine, providers, log snapshots (`assistant/`)
    └── Rust Security Broker (`security/`)
        ├── Typed capabilities, policy, canonical digests
        ├── Single-use grants and context redaction
        └── Tamper-evident audit log
```

---

## Current Implementation Status (2026-12-16)

| Area | Status | Notes |
| --- | --- | --- |
| SSH terminal / PTY / reconnect | Implemented | Real `russh` transport, multi-tab, bounded buffer, lifecycle feedback |
| SSH Agent authentication | Implemented | Capability-gated; disabled in isolated trial/memory-only profiles |
| Jump host chains | Implemented | Up to 8 hops; each hop has its own credentials and host-key check |
| Host groups / favorites / recents | Implemented | Durable native stores, truthful recent history |
| Named workspaces | Implemented | Restores tabs/panel layout only; no hosts, credentials, or auto-connect |
| Security Broker / approvals / audit | Implemented | Every mutation requires a bound, single-use user approval |
| SFTP browse / preview / mutations / transfers | Implemented | Guarded create, rename, delete, upload, download, cancel |
| SFTP text editor + atomic save | Implemented, server-dependent | Requires OpenSSH `posix-rename@openssh.com` v1 + `fsync@openssh.com` v1; otherwise fails closed |
| Remote log snapshot / refresh / follow | Implemented | Snapshot + manual refresh + optional auto-refresh + bounded incremental follow |
| AI chat, providers, log context | Implemented | DeepSeek/OpenAI/Anthropic/Gemini/Ollama; streaming and cancellation |
| Processes / Docker / Cron tools | Implemented | Read-only inspection plus review-gated kill/restart |
| Snippets + search | Implemented | Local catalog, search, terminal prefill only |
| Local (L) port forwarding | Implemented | Loopback listener over SSH `direct-tcpip`; saved definitions and edit |
| Dynamic (D) SOCKS5 forwarding | Implemented | Loopback-only RFC 1928 CONNECT/no-auth proxy; host-bound, no offline reservation |
| Remote (R) port forwarding | Implemented (restricted) | Server loopback listener → local `127.0.0.1` target only; host-bound, no reservation; see threat design |
| Serial console | Implemented | Local `COM*`/`/dev/tty*` device, 8N1, explicit open; disabled in isolated trial |
| TIL local terminal | Implemented | Allowlisted local shell in a native PTY (ConPTY/openpty); disabled in isolated trial |
| RDP transport | Implemented (restricted) | Direct NLA-only viewer with SHA-256 certificate pinning; no clipboard/audio/drives, no gateway, no dynamic resize |

---

## Capabilities

### Hosts, jumps, and workspaces

- Host CRUD, groups, favorites, live search, and native recent-connection history.
- An SSH or RDP password belongs to one host record, protocol, address, port and username. Changing one of these endpoint fields requires a password for the new endpoint. Renaming the profile or changing only ASCII letter case in the address preserves the match. Older passwords without an endpoint binding need to be entered again.
- Jump-host chains up to 8 hops: every hop is authenticated and host-key verified independently, and each handshake is carried over the previous hop's SSH `direct-tcpip` channel. Cycles and over-deep chains are rejected before connecting.
- Named workspace snapshots stored in the native layout catalog. Switching restores the visible tabs and panel layout; it does not dial SSH or read credentials.
- `Ctrl+Shift+P` opens the command palette for host selection, panel visibility and AI search focus. `Ctrl+K` focuses the AI input. Both shortcuts leave terminal keystrokes alone.
- Restored tabs check the current runtime mode before reconnecting to a local shell, serial device or a host using SSH Agent. If the lookup fails, retry it in the terminal panel and then explicitly connect.

### Terminal and session lifecycle

- Real PTY sessions with multi-tab isolation, reconnect, ANSI sanitization, bounded scrollback, and explicit disconnect causes (including SSH keepalive timeouts).
- SSH and serial terminals keep their screens and receive output while another tab is selected. Closing a session releases its renderer. Clearing the screen leaves the native SSH history intact.
- The SFTP drawer, remote logs and terminal context for AI apply to SSH. With a local shell, serial console or RDP tab selected, the assistant offers chat without a terminal attachment.
- Font size and scrollback preferences persist and apply in place to active, background, and newly created tabs without reconnecting.
- Browser-preview mode is explicitly simulated and never claims a live SSH session.

### Serial console

- Host profile protocol `Serial` opens a local `COM*`/`/dev/tty*` device with 8 data bits, no parity, one stop bit, and no flow control.
- Baud rate is stored per host (1200–230400); the device path is validated against an OS-specific allowlist before any native open call.
- Connecting is an explicit user action. The isolated trial profile disables local hardware access; jump routing, SFTP, host tools, port forwarding, and AI log context remain SSH-only.

### TIL local terminal

- Host profile protocol `TIL` launches an allowlisted local shell in a native PTY (ConPTY on Windows, openpty on Unix).
- Shell selectors are limited to the platform defaults plus PowerShell/pwsh/cmd (Windows) or bash/zsh/sh (Unix); a host record cannot launch an arbitrary executable.
- After system confirmation, the shell opens in a dedicated window. Wait for the connected indicator there before typing. The window receives its own output and terminal preferences. Closing it ends the local session.
- The workspace tab shows connection status. Switching tabs keeps the local window open. The isolated trial profile disables local shell access.

### RDP remote desktop

- Host profile protocol `RDP` opens one direct desktop (default port 3389) with mandatory NLA (CredSSP/NTLM) over TLS.
- Server identity is a per-`host:port` SHA-256 pin of the DER certificate. First use shows the full fingerprint and sends no password; a changed certificate fails closed until the old pin is explicitly removed in Settings.
- The requested desktop is bounded to 800×600…1920×1200. Damage rectangles are pushed to a canvas as RGBA frames; keyboard scan codes and mouse/wheel events are generation-checked batches.
- Clipboard, audio, drive/printer/smart-card redirection, RDP gateway, UDP transport, Kerberos, dynamic resize, and RemoteApp are not implemented. RDP sessions are not exposed to AI context or terminal text input.

### Security Broker and guarded operations

- Typed capabilities, canonical digests, policy evaluation, single-use grants, and a hash-chained audit log.
- Operation review distinguishes read-only access from mutating SFTP, command, process, Docker, and forwarding actions.
- All real mutations remain `ConfirmPerOperation`; AI proposals cannot execute themselves.

### SFTP and remote logs

- Directory navigation, file preview, guarded mutations, upload/download with progress and cancellation.
- Use checkboxes or Ctrl/Cmd-click to select up to 50 files in one directory. A plain row click selects just that file. The header checkbox skips directories and symbolic links. Links are marked and can be selected explicitly. In directories with more than 50 eligible files, select individual rows.
- **复制路径** copies one absolute remote path per line in listing order. **下载** asks for a local save location for each selected file in that order. The next dialog opens only after the previous download succeeds. Cancelling the dialog or encountering an error leaves unfinished items selected.
- **停止后续下载** lets the current file finish. Use the transfer row to request cancellation of the active transfer. Changing the path, refreshing the directory, changing tools, or leaving the session discards the selection and stops further dialogs. An already dispatched native transfer may still finish.
- The queue keeps active transfers and the latest 50 finished rows for the current SSH session and generation. If a transfer ends during publication, check the destination before retrying. Upload, rename and delete still use individual operation reviews.
- Text editor with native revision tokens, conflict detection, draft retention, and a 512 KiB UTF-8 limit.
- With unsaved edits, a desktop close request keeps the draft in memory. Save or explicitly discard it, then close the window again. Browser reload uses the browser's own leave prompt. Drafts are not persisted to disk and cannot survive a crash or forced exit.
- If the editor loses its SSH session, it keeps the draft and discards late reads and pending review preparations. Return to the original host and choose **重新读取** to compare the draft with the current server version before requesting review.
- Atomic save writes a temporary file, verifies and fsyncs it, then atomically renames it over the target. The save path fails closed if the server does not advertise the required OpenSSH extensions.
- Remote log viewer supports bounded snapshots (64 KiB cap, 500 lines), optional auto-refresh, and incremental follow by polling an offset. Follow is read-only and explicitly user-enabled.

### AI and context

- Chat with checklist/evidence/proposal rendering; all actionable output goes through Operation Review.
- Provider configuration, live model fetch, connectivity tests, streaming, and cancellation.
- Remote log snapshots can be attached as bounded, redacted AI context through a native single-use approval token; raw log text is not pasted into chat drafts.

### Host tools

- Process inspection with review-gated kill proposals.
- Docker container status/logs with review-gated restart proposals.
- Read-only `crontab -l` viewer.
- Seven built-in snippets can be searched by title, command or category. Prefilling never executes a command. Two service snippets can also submit a typed operation for review (inspect Nginx or restart the app service).

### Port forwarding and network boundaries

- Local (L) forwarding binds `127.0.0.1` only and relays accepted connections over SSH `direct-tcpip`.
- Saved definitions persist without auto-starting listeners; start/stop/delete/edit are separate user actions.
- A saved rule can be edited only when it is stopped and its owner context is available; restart is an explicit stop-then-start flow.
- Dynamic (D) forwarding runs a loopback-only SOCKS5 proxy (RFC 1928 CONNECT, no-auth subset). Each accepted client chooses its target, and the connection is carried over an SSH `direct-tcpip` channel from the server side. A dynamic rule is host-bound, requires a live session, and cannot be saved as an offline port reservation; the handshake and channel open share a 10-second absolute budget, and a success reply is sent only after the SSH channel is genuinely open.
- Remote (R) forwarding asks the SSH server to listen on its own `127.0.0.1` and carries incoming connections back to a local `127.0.0.1` target. The bind address is fixed natively, the local target is validated as loopback-only, the rule is host-bound (no reservation), and every start is an explicit user action. The remote server's local users can reach that port while the rule is active; see the [threat design](docs/security/remote-forward-threat-design.md).

### Isolated trial profile

- `--isolated-trial <DIR>` routes app state, SFTP staging, and WebView2 data to a validated leaf directory, uses an in-memory secret store, and advertises the memory-only lifetime in the UI.
- This is an application-level partition, not an OS sandbox or network isolation layer.

### Configuration

- Portable export/import for supported configuration data, with explicit import modes and truthful result reporting.

---

## Trial Boundary

The application is suitable for the built-in Demo workflow, supervised trials against a disposable SSH test host, local serial-console sessions against a device the operator explicitly selects, local-shell sessions in an explicitly opened TIL terminal, and an operator-initiated RDP desktop against a host whose certificate fingerprint was confirmed. Real SSH terminal, host-key trust, SSH Agent, jump routing, read-only SFTP, guarded SFTP mutations/transfers, atomic text save on compatible OpenSSH servers, AI configuration/chat, process/Docker/Cron inspection, remote log follow, local (L) and dynamic SOCKS5 forwarding, restricted remote (R) forwarding, Serial console, TIL local terminal, and the restricted RDP viewer are wired to the native backend.

It is **not** approved for an irreplaceable production server. Acceptance against an operator-owned, non-disposable server, real Windows RDP interoperability, the final security scan, and signing/installer acceptance remain outstanding. RDP is NLA-only and pinned-certificate-only: it has no clipboard, audio, drive redirection, gateway, or dynamic resize, and its certificate pin is independent of SSH host keys. Dynamic SOCKS5 and remote (R) forwarding are available only in their documented restricted scopes and require a live, host-key-verified SSH session; Serial and TIL are local-only and disabled in isolated trials.

---

## Testing & Quality Gates

### SFTP transfer regression on 2026-12-16

Default parallel Vitest passed **1,123 tests in 71 files**, including 24 new
selection, download and transfer queue cases. Svelte reported zero errors and
zero warnings. Vite generated eight outputs in memory. The frontend checks
used mocked native file dialogs and clipboard operations. The existing jsdom
canvas limitation and Vite mixed-import notices remain.

The Windows offline Rust library suite passed **846 tests** with 8 ignored.
Formatting and Clippy passed with warnings denied. All **8 SFTP cases** passed
against the project OpenSSH image on loopback, including byte-for-byte upload
and download, upload cancellation, and a download disconnected after the first
progress event. A packaged desktop check of sequential save dialogs remains
pending.

### Local regression on 2026-12-15

Default parallel Vitest passed **1,099 tests in 70 files**. Svelte reported zero
errors and zero warnings. Vite generated eight outputs in memory. The window
close tests used a simulated native event and browser reload. A packaged
desktop check of the new draft warning is still pending. The logs include the
jsdom canvas limitation and Vite's mixed static/dynamic import notices for the
Tauri API.

The Windows offline Rust run passed **844 library tests**, with 8 ignored. Formatting
and Clippy with warnings denied passed. The 29 Docker tests were ignored by the
offline run. A separate loopback run against the pinned OpenSSH image passed all
**29 cases** (27 general cases, key pinning and key rotation) plus **5 atomic-save
cases**. The local runner used fresh volumes and the same published port for
both host keys. It did not run the shared Compose reset procedure.

The Windows fixture helper ran locally. The hosted GitHub Actions workflow and
the two dependency audit steps were not exercised in this run.

### Frontend verification on 2026-12-14

The default parallel Vitest run passed **1,075 tests in 68 files**. Svelte reported zero errors and zero warnings. An in-memory Vite production build produced eight outputs, including the dedicated local terminal bundle. These checks used simulated IPC for the workspace and SFTP tests. They did not start a desktop client or contact a server.

### Earlier verification on 2026-11-24

- Frontend: **63 test files / 1028 tests passed**; `svelte-check` **0 errors, 0 warnings**.
- Rust: **834 library tests passed, 8 ignored**. The old Docker harness reported 29 successes even when it returned early without a fixture. Those results do not establish live coverage. Formatting and Clippy with warnings denied passed. In-process coverage included forwarding, serial and TIL actors, jump chains and the restricted RDP viewer. See the [transport reliability notes](docs/TRANSPORT_RELIABILITY_20261125.md).
- The JSDOM canvas diagnostic printed by Vitest is nonfatal and does not affect test outcomes.
- Frontend JSDOM/component tests do not represent a packaged desktop acceptance or a live SSH connection.
- The live Docker-backed end-to-end suite and the separate SFTP atomic-save suite were not run in that verification pass.

### Windows native test setup

Run from the project root in a fresh PowerShell session. The CI helper creates a
seeded port-forwarding file and a junction in the dedicated test directory. It
exports the three required fixture variables in this process. Reuse the same
Cargo directory for the entire run.

```powershell
$ErrorActionPreference = 'Stop'
$run = 'local-' + [guid]::NewGuid().ToString('N')
$state = Join-Path $PWD '.agy-worker-state'
$env:CARGO_TARGET_DIR = Join-Path $state "$run.cargo-target"
$fixtures = Join-Path $state "$run.fixtures"
New-Item -Path $fixtures -ItemType Directory | Out-Null
& .\tests\ci\prepare-native-fixtures.ps1 -FixtureDirectory $fixtures
$env:TEMP = $env:TMP = $env:TMPDIR = (New-Item -ItemType Directory -Path "$fixtures\tmp").FullName
Push-Location src-tauri
try {
    cargo fmt --check
    if ($LASTEXITCODE) { throw 'Formatting failed' }
    cargo clippy --locked --all-targets -- -D warnings
    if ($LASTEXITCODE) { throw 'Clippy failed' }
    cargo test --locked
    if ($LASTEXITCODE) { throw 'Rust tests failed' }
} finally { Pop-Location }
```

Keep logs and any generated application binaries. Follow the repository cleanup
rules for the two dedicated paths after the processes exit. Inspect the whole
inventory first and unlink the verified test junction without traversing it.
Ordinary tests report Docker cases as ignored. The separate Docker runner
enables the SSH suite explicitly. The five atomic-save tests additionally
require a matching pinned image, run-scoped manifest and remote marker.

---

## Running Locally

```bash
npm install
npm run tauri:dev     # develop the desktop app
npm test              # Vitest
npm run check         # svelte-check
npm run build         # frontend production build
```

For Rust checks, use the [Windows native test setup](#windows-native-test-setup) above.

Disposable Docker SSH/SFTP/port-forward E2E:

```bash
tests/e2e/run.sh
```

Isolated trial profile:

```powershell
shellaxon.exe --isolated-trial D:\shellaxon-trial
```

---

## Repository Structure

```
shell_axon/
├── docs/
│   ├── DEVELOPMENT_PLAN.md                    # Roadmap, phase records, current status
│   ├── tech-debt.md                           # Measured oversized files and split plan
│   ├── SOCKS5_DYNAMIC_FORWARD_PROGRESS.md     # Protocol-core scope and remaining runtime work
│   ├── SFTP_ATOMIC_TEXT_SAVE_PROGRESS.md      # Atomic-save design, evidence, limits
│   ├── PORT_FORWARD_*_PROGRESS.md             # Persistence/edit delivery records
│   ├── SSH_*_PROGRESS.md                      # Agent, idle-liveness, disconnect causes
│   └── security/threat-model.md               # Threat model and invariants
├── src/
│   ├── components/                            # Svelte 5 UI (terminal, SFTP, workspace, review)
│   ├── services/                              # IPC client, layout, log follow, palette, prefs
│   ├── types/                                 # Host, session, workspace, security contracts
│   ├── __tests__/                             # Vitest suites and mounted harnesses
│   └── App.svelte                             # Workspace coordinator
├── src-tauri/
│   ├── src/
│   │   ├── api.rs + api/                      # Tauri commands and domain helpers
│   │   ├── security/                          # Broker, digests, policy, grants, audit
│   │   ├── hosts/                             # Hosts, groups, recency, jump validation
│   │   ├── session/                           # SSH, PTY, SFTP, atomic save, forwarding
│   │   ├── settings/                          # Secret store, layout, workspaces
│   │   ├── assistant/                         # Providers, engine, log context
│   │   └── runtime_profile.rs                 # Isolated trial profile
│   ├── tests/e2e_docker.rs                    # Docker-backed integration suite
│   └── Cargo.toml
├── tests/e2e/run.sh                           # Disposable sshd E2E runner
└── .github/workflows/ci.yml                   # Format, lint, tests, dependency audits
```

---

## Documentation Index

- [Development plan](docs/DEVELOPMENT_PLAN.md)
- [Threat model](docs/security/threat-model.md)
- [Remote-forward threat design](docs/security/remote-forward-threat-design.md)
- [RDP threat design](docs/security/rdp-threat-design.md)
- [AI execution isolation](docs/architecture/ai-execution-isolation.md)
- [Technical debt and IPC split plan](docs/tech-debt.md)
- [SOCKS5 dynamic-forward progress](docs/SOCKS5_DYNAMIC_FORWARD_PROGRESS.md)
- [Remote-forward progress](docs/REMOTE_FORWARD_PROGRESS.md)
- [Serial console progress](docs/SERIAL_TRANSPORT_PROGRESS.md)
- [TIL local terminal progress](docs/TIL_LOCAL_TERMINAL_PROGRESS.md)
- [SSH jump-chain progress](docs/JUMP_CHAIN_PROGRESS.md)
- [RDP transport progress](docs/RDP_PROGRESS.md)
- [Transport reliability fixes](docs/TRANSPORT_RELIABILITY_20261125.md)
- [SFTP atomic text-save progress](docs/SFTP_ATOMIC_TEXT_SAVE_PROGRESS.md)
- [Port-forward persistence progress](docs/PORT_FORWARD_PERSISTENCE_PROGRESS.md)
- [Port-forward edit progress](docs/PORT_FORWARD_EDIT_PROGRESS.md)

---

## License

Apache-2.0
