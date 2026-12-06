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
  - Full CRUD operations for host profiles; real transports are SSH, local Serial, TIL local terminal, and a restricted direct RDP viewer (pinned certificate + NLA; no clipboard/audio/drives/gateway/resize).
  - Validation for port bounds, hostnames, serial device paths/baud rates, TIL shell selectors, RDP username/password/desktop bounds, protocols, and groups.
  - Live filtering by search keyword, favorite status, group categorization, and truthful "最近" (recent) connection history.
  - Truthful recent host history store (`recent_hosts.json` via `StorageManager`, bounded to `MAX_RECENT_HOSTS = 2000`) recording qualifying events exclusively upon genuine native successful connection (`status == Connected`), ordered chronologically most-recent-first across groups with deterministic tie-breaks, deduplicated by host ID, and pruned of deleted or unknown hosts.
  - Read-only IPC query command `list_recent_hosts` exposing recent connection history without mutation IPC, with rollback on persistence failure preserving active sessions.
  - Native store with deterministic fixtures and unit test suite.
  - Complete persisted host-group management UI with empty group visibility, zero member count display, compact standalone group creation in header, accessible rename/delete, and Up/Down group order controls operating on complete persisted ID payloads with truthful boundary states.
  - Single-flight operation guards in both handlers and DOM, latest-only read revision tracking, monotonic action tokens, truthful delete rejection feedback, and read-only retry on reload failure without repeating mutations.
  - Protection of `未分组` and legacy unbacked buckets from invalid reordering or fake entity creation.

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
  - Local (L) port forwarding: a loopback listener relays each accepted connection over an SSH `direct-tcpip` channel.
  - Dynamic (D) SOCKS5 forwarding: a loopback-only RFC 1928 CONNECT/no-auth proxy. Each client chooses its target; the rule is host-bound, requires a live session, and has no offline reservation mode. Remote (R) forwarding is implemented in its restricted form (server loopback listener to a local `127.0.0.1` target; see `docs/security/remote-forward-threat-design.md`).
  - Frontend port forwarding owner-session preservation: snake_case/camelCase row mapping preserves owning session ID, distinguishing deliberate empty reservations from missing/unknown owner data; prevents silent owner upgrades or active-session fallbacks; enforces matching connected session context before SSH resume; explicitly non-atomic two-phase delete-plus-start restart lifecycle with origin re-validation between delete and start steps; truthful error reporting with recreation guidance; monotonic view revision and A → B → A context/tab invalidation; authoritative native-settlement current-view reconciliation without reviving stale writes or clearing newer action errors; snapshot ordering protection; unconfirmed snapshot and sync failure reactive feedback with explicit non-destructive user retry and handler/DOM action gating (PF08); authoritative coalescing of same-origin interleaved restarts and out-of-order stale/new mutations (PF09); test teardown without blanket promise rejection suppression (PF10); operation lifetime single-flight locks; and truthful browser simulation traffic flag (`isTunnel: false`).
  - Process inspector with live search, monotonic view revision invalidation on tab departure, truthful pending proposal preparation wording, independent origin/target proposal locks, and security review termination triggers.
  - Docker container monitoring with monotonic view revisions, container restart proposal locks, safe log inspection with replacement container identity, and restart review triggers.
  - Quick snippet library with terminal insertion and high-risk review modal triggers; proposal preparation readiness enforcement in DOM and handler with truthful missing/offline/connecting/unknown notices, immutable originating context capture, monotonic context epoch and view revision ownership guards, origin/session/snippet operation locks with single-flight duplicate protection, and native host/session metadata match validation.
  - Bounded, read-only crontab viewer using the fixed `crontab -l` command, with truthful initial unselected/offline notices and view lifetime departure invalidation.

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
  - Production text overwrite uses the revision-bound atomic save path (`sftp_atomic*`): temporary file, server-side fsync, and OpenSSH `posix-rename@openssh.com` replacement. It fails closed when the server does not advertise those extensions.

- **Port Forwarding Lifecycle (`src-tauri/src/session/port_forward.rs`)**:
  - Local (L) forwarding over a real SSH `direct-tcpip` channel, bound to loopback only; dynamic (D) SOCKS5 and restricted remote (R) forwarding are implemented (see the SOCKS5 and remote-forward threat-design documents).
  - Status management (`active`, `paused`), byte counter accounting, and graceful shutdown.
  - Saved local-forward definitions now persist under the injected storage root with explicit host/reservation ownership; restart restores definitions without starting listeners. Saving, starting, stopping and deleting are separate user actions.
  - Source/offline acceptance on 2026-11-17: frontend check 0 errors/0 warnings, 996 default-parallel tests; native all-test-target compilation and 27 directed tests passed. No new application package or desktop acceptance in this phase. See `D:\irain\shell_axon\docs\PORT_FORWARD_PERSISTENCE_PROGRESS.md` for raw evidence and owned-cache cleanup.

- **Remote Host Tools & Container Operations (`src-tauri/src/session/tools.rs`)**:
  - Host process inspection and Docker container status querying.
  - Native generation of high-risk broker proposals (`kill -9 <pid>`, `docker restart <container>`) requiring explicit human authorization.
  - Interactive terminal channel with window resizing (`resize_terminal`) and bounded circular buffer history.

### External Configuration & Deployment Prerequisites (Ongoing Scope)

- Deployment environments require configuring real remote SSH host credentials in settings or the system keyring.
- External AI provider connectivity requires outbound internet access and valid user API keys.
- Hardware-backed FIDO2/TouchID presence confirmations for critical production mutation grants.
- A disposable real-server end-to-end campaign and the final security scan are required before production-server approval.
- RDP is implemented as a restricted direct viewer: pinned SHA-256 certificate, mandatory NLA, bounded desktop, and keyboard/mouse input. Clipboard/audio/drive redirection, RDP gateway, UDP transport, Kerberos, dynamic resize, and real Windows interoperability acceptance remain future work. Dynamic (D) SOCKS5 and remote (R) forwarding are implemented under their documented loopback-only, host-bound scopes; Serial and TIL are implemented as local, explicitly opened transports.

## Functional regression pass — 2026-10-09

- AI history is scoped to the selected host, including pure chat while a real host is disconnected. Native requests reject missing or foreign explicit conversation IDs before provider dispatch; a host-only chat does not attach terminal output or issue executable proposals.
- Stopping generation immediately shows an interruption notice, including before the first token. Late tokens, final replies, duplicate cancellation events, and delayed cancellation acknowledgements cannot overwrite a newer request.
- Delayed conversation creation, clearing, deletion, and their errors cannot replace another host's selection or messages, including an A → B → A switch. Normal same-view toolbar actions remain covered.
- Verified locally: `npm run check` (0 errors, 0 warnings), `npm test` (284 tests across 20 files), `npm run build`, `cargo fmt --check`, and `cargo test --offline --locked --lib -j 1` (447 passed; the Windows Credential Manager round-trip test remains ignored).
- These are automated local regression results, not a new packaged desktop release or acceptance against the user's server/provider. The final security scan is still deferred until functional work is complete. Regenerable `dist` and Rust `target/debug` output is cleaned after verification; existing release output is preserved.

## AI session lifecycle follow-up — 2026-10-09

- Connected AI requests capture the SSH session ID and generation. Disconnect, session replacement, or generation change immediately stops local streaming, shows an interruption reason, and requests native cancellation; pure chat remains independent of SSH connectivity.
- Hiding/unmounting the assistant cancels its pending request and invalidates pending history, reply, and preview callbacks. Streaming listeners subscribe independently of configuration loading, and late subscription handles are released after destruction.
- Context preview uses the current input draft, not a previously submitted prompt. It refreshes on host/session/conversation/selection changes, rejects stale or mismatched native metadata, and offers explicit refresh/retry. The UI identifies it as a snapshot rather than a frozen future request body.
- Real hosts do not show the unsupported automatic log toggle. Disconnected hosts display pure-chat mode; their terminal toggle is disabled. Drafts and retry prompts are discarded when the selected host/conversation changes so they cannot spill into another chat.
- Verified locally: `npm run check` (0 errors, 0 warnings), `npm test` (303 tests across 20 files), `npm run build`, and `git diff --check`. No Rust source changed in this follow-up; the preceding 447-pass Rust result remains the native baseline, not a newly rerun result.
- Next functional gaps verified in source: live synchronization of AI configuration/default-provider changes into an already-open assistant, and user-selected real remote log monitoring (the existing split log viewer is Demo-only). Future transports and production SFTP overwrite remain deliberately out of scope; the final security scan and packaged-release acceptance are still pending.

## AI configuration live synchronization — 2026-10-09

- Successful provider save/delete, app settings/default save, and configuration import emit safe typed mutation events (`AiConfigMutationEvent`) through `SettingsModal` and `App` to an already-open `AiAssistantPanel`, without closing/reopening the panel.
- Provider deletion in `SettingsModal` strictly evaluates the boolean return value from `deleteAiProvider`. If deletion returns `false`, no mutation event is emitted, valid in-flight AI requests remain uninvalidated, the form state is preserved, and actionable visible feedback prompts the user to refresh the list. True persistence success emits immediately before any fallible display rereads.
- Notification events carry only safe revision counters and non-sensitive identifiers; credentials, passwords, and raw import text never enter mutation events or frontend comparison state.
- Coherent configuration reload atomically refreshes providers, preferences, and the effective provider/model header using backend-authoritative default rules. Overlapping reloads and teardown are protected by latest-only epochs; reload failures render a visible error banner with a retry path and block sends until resolved.
- In-flight generation is locally invalidated and cancelled with a visible reason when its effective provider, model, generation options, timeout, or active-provider credential configuration changes. Unrelated provider edits and unchanged preferences leave valid generation uninterrupted.
- Explicit configuration refresh guards new submissions from silently mixing stale settings, while initial mount preserves independent stream listener registration without dropping early tokens. Host-scoped conversation history, active conversation ID, and draft text are fully preserved.
- Test discovery is explicitly source-only (`src/**/*.{test,spec}.{js,ts}` in Vitest configuration) to prevent worker baselines or state directories from being mistakenly discovered.
- Verified locally: `npm run check` (0 errors, 0 warnings), plain `npm test` (337 tests across 21 files passed), `npm run build` (production build succeeded in 2.73s), and `git diff --check` (clean, exit 0). No Rust source changed; the prior 447-pass Rust suite remains the native baseline rather than a newly rerun result. Target `dist` produced by the verification build was verified and safely cleaned.
- Real desktop acceptance testing on user servers/providers and the final security audit scan remain pending. The project as a whole is not claimed complete.

## Bounded Remote Log Viewer (Snapshot + Manual Refresh) — 2026-10-09

- Real connected SSH hosts offer an opt-in, collapsible remote log viewer inside `TerminalPanel` (`btn-toggle-remote-log`), hidden by default to preserve terminal space with zero gutter overhead.
- User explicitly specifies an absolute remote path (e.g. `/var/log/syslog`) and clicks load. No paths are hardcoded or automatically read on connection.
- Isolated demo backend and showcase remain untouched for demo sessions; real production sessions strictly fail closed if demo mode is requested, and demo hosts never receive real tail reads.
- Native read-only log tail IPC (`read_remote_log_tail` / `SessionSftpManager::read_log_tail`) performs read-only SFTP seeking near EOF with bounded size (default 32 KiB, hard cap 64 KiB, bounded to 500 lines). Non-regular files, directories, FIFOs, binary files (NUL bytes), ambiguous file types, and non-UTF-8 encodings are rejected honestly without raw backend leakage.
- File metadata, type, and size are bound to the open file handle (fstat) rather than stale pre-open path stats. In-place file shrink and early EOF fail closed cleanly without reporting false 0-byte empty results.
- UTF-8 tail decoding strictly trims only legitimately split continuation bytes (at most 3) at truncated starts and rejects invalid byte prefixes like `0xFF`/`0xFE`.
- Strict host ID, session ID, and session generation validation both pre-I/O and post-I/O prevents race conditions across disconnects, session swaps, and reconnects.
- Frontend component `RemoteLogPanel` separates physical pending-read ownership (`isReadPending`) from presentation selection state (`isLoading`), acquiring the guard synchronously before IPC dispatch and releasing it only when that specific read settles (success or rejection). Path edits, same-generation disconnect/reconnect, and host/session transitions invalidate UI presentation but do not prematurely release the physical guard, preventing stacked IPC reads. The scoped in-flight coordinator in `src/services/tauriClient.ts` prevents duplicate unresolved reads across panel close/reopen for the same host/session/generation without serializing independent hosts.
- Snapshot and manual refresh remain the bounded scope; continuous auto-follow / tail -f monitoring and full project security audit remain deferred.
- Packaged desktop acceptance testing on user-owned production servers and the final security scan remain pending. The project as a whole is not claimed complete.

## SFTP Context Isolation & Confirmed Directory Ownership — 2026-10-10

- Context-owned directory rows, selection, confirmed path, path draft, and in-flight/open file preview are immediately invalidated upon disconnect, error, connecting status, absent session, or host/session transitions regardless of the selected tool tab. Switching between tools (e.g. SFTP -> ports/processes -> SFTP) tracks transitions cleanly so A -> other tool -> B -> A cycles never preserve stale snapshots or callbacks, while SFTP directory fetching remains conditional on the SFTP tab being active without hidden loads.
- Separated the user-editable path draft (`currentPath`) from the confirmed directory snapshot (`confirmedPath`). Remote file operations (upload, download, create, rename, delete, preview) build paths strictly from the confirmed directory snapshot, and are disabled and guarded while the displayed draft differs from the confirmed canonical path, while listing/navigation is pending, or while snapshot owner identities do not match the active context. Canonical equivalent valid drafts (e.g. trailing slash) remain coherent, while malformed or empty drafts never create root mutation targets. Genuinely confirmed root directory `/` remains fully valid without blanket banning or fallback, and confirmed empty directories permit appropriate create/upload actions while disabling file-targeted actions.
- Monotonic directory revision (`sftpDirectoryRevision`) and snapshot ownership metadata (`snapshotHostId`, `snapshotSessionId`, `snapshotEpoch`, `snapshotDirRevision`, `snapshotPath`) track view lifetimes. Navigating directories in the same session (A -> B -> A) rejects late success, error, finally, and review callbacks from prior views. Proposal `onSuccess` callbacks verify origin context epoch, directory revision, and path, reloading only a still-current originating view with explicit arguments rather than whichever directory is currently selected.
- Preview lifecycle is strictly ownership-bound: `handlePreview`'s `finally` block only resets `previewLoading` when the completion owns the active preview epoch, context epoch, directory revision, and confirmed path; stale callbacks never call `closePreview()` or mutate replacement previews (including same-name files across close/reopen or directory transitions).
- Directory navigation (`loadAndConfirmDirectory`) and initial session loading (`loadInitialSessionDirectory`) coherently reset/close active or pending previews at the directory revision increment boundary, preventing stranded loading previews.
- Selecting the same file in row selection preserves in-flight preview loading without prematurely incrementing `previewEpoch`, while selecting a different file closes preview cleanly.
- `reloadSftp` strictly validates supplied target paths and rejects invalid or blank operation drafts without silent `'/'` substitution, preserving legitimate explicit `'/'` and existing remote-home discovery, fallback, and retry workflows.
- Centrally owned unmount and settlement in test suites guarantee deterministic test cleanup without leaking mocks or mounted harnesses across failed tests. Minimal negative checks verify stale operation rejections cannot overwrite active notice/error, pending directory listing disables toolbar and row actions without dispatching requests, and teardown/unmount followed by late completion does not reopen UI or dispatch review/reload callbacks.
- Verified locally with 21 dedicated regressions in `sftpContextIsolation.test.ts` (54 passed tests across all 3 SFTP suites, 387 total passed frontend tests across 23 files), `npm run check` (0 errors, 0 warnings), `npm run build`, and `git diff --check`. Native Rust code, manifests, and desktop packaging remain untouched.

## Host Tools Context Isolation & Ownership — 2026-10-10

- Auxiliary host tools (processes, Docker containers, crontab scheduled tasks) are bound to a coherent context ownership model: immutable originating host/session/status, monotonic context epoch, and per-tool request identity.
- Transitions across host, session, or connection status immediately invalidate stale rows, errors, and loading state across all auxiliary tool snapshots regardless of the visible tab, while hidden tools avoid issuing speculative list requests.
- Tool read and action dispatch are gated strictly on real selected host and session with connected status (`connected`), providing honest offline, connecting, and error notices without treating undefined status as ready.
- Process kill and Docker restart proposals capture immutable target and origin context before IPC dispatch; stale clicks and duplicate pending operations are guarded in handlers and DOM (verified with routed delegation positive controls in the green suite; historical production-mutation negative-control runs have no retained log records in-project and remain unconfirmed); proposals reject cross-context reviews and restrict `onSuccess` refreshes strictly to still-current originating views.
- Docker log dialog reads maintain monotonic dialog and request identity bound to container and origin context; closing/reopening, switching containers, context transitions, and unmount invalidate stale reads without overwriting newer dialogs or releasing loading state. Restored manual-refresh out-of-order settlement preserves latest reads and loading states across both older-settles-while-pending and newer-resolves-first / late-older-settlement/rejection cases.
- Verified with 44 dedicated regressions in `hostToolsContextIsolation.test.ts` (135 tests across 5 host/sftp/port tool suites, 468 total frontend tests across 25 files passed), `npm run check` (0 errors, 0 warnings), `npm run build`, and `git diff --check` (measured outputs and exit codes recorded under `.agy-worker-state/host-tools-context-state-20261010-04.<gate>.log` and `.verification.json`).

## Host Group Management UI Hardening — 2026-10-12

- Captured `onGroupsChanged` callback before mutation IPC dispatches, guaranteeing exact-once notification on genuine commit even after component unmount; false deletion (`success === false`) and rejected mutations emit zero success notifications.
- Parent reconciliation is initiated promptly upon native mutation acknowledgement without serial delay behind child list rereads, while in-flight locks remain active until all dependent reads settle.
- Originating modal and creator draft isolation: monotonic generation tokens (`hostModalGeneration`, `inlineCreatorGeneration`, `standaloneCreatorGeneration`) and captured selection tokens prevent completion of an older operation from altering replacement modals, resetting new drafts, or overwriting manual selection changes.
- Escape key and Cancel triggers are safely enabled during pending mutations without releasing global operation locks or reviving stale drafts; routed Escape on the inline creator closes only the creator layer while preserving host modal visibility; inline creator cancellation invalidates local form selection while preserving global group persistence.
- Whole read-only recovery acquires synchronous pending ownership and monotonic token validation before asynchronous parent dispatch, preventing duplicate overlapping parent and list reads across DOM and handlers without blocking modal closure.
- Independent unresolved parent refresh and list load error state separation preserves honest saved-but-refresh-failed classification, explicit read-only retry entry in DOM and handler, and action gating until recovery succeeds; clearing only resolved causes.
- Group reordering under narrowed views (such as the favorites filter) preserves and transmits the complete persisted native ID payload.
- Central owned unmount in test harness ensures clean, deterministic Vitest teardown without unhandled rejections or dangling asynchronous operations.
- Verified with 36 dedicated regressions in `hostGroupManagement.test.ts` (63 tests across 5 focused suites passed, 514 total frontend tests across 27 files passed), `npm run check` (0 errors, 0 warnings), `npm run build`, and `git diff --check` (measured outputs and exit codes recorded under `.agy-worker-state/host-group-ui-completion-20261012-03.<gate>.log` and `.verification.json`).

## Panel Resizing & Workspace Dimension Persistence — 2026-10-12

- Restores persisted panel dimensions from `getWorkspaceLayout` (host width 200..560 default 260, AI width 280..720 default 380, SFTP height 140..720 default 240) and renders actual restored values instead of CSS or hardcoded constants, with validation against missing, NaN, non-finite, and fractional numbers.
- Unobtrusive drag handles (`PanelResizeHandle.svelte`) are placed at actual visible boundaries (host/main, main/AI, terminal/SFTP); handles and gaps are cleanly suppressed when a panel is collapsed or when the host list is unavailable on other navigation views. Restoring panels preserves the user's preferred dimension without introducing duplicate settings or collapsed rails.
- Correct pointer expansion directions: host rightward expands, AI leftward expands, and bottom SFTP upward expands. Dragging utilizes pointer capture, primary-button filtering, live view-only preview (zero intermediate IPC writes during moves), and commits the final intended size upon pointer completion.
- Reverts uncommitted live previews cleanly on Escape, pointer cancellation, or lost pointer capture without redundant dimension writes, cursor leaks, or user-select override stranding. Closing/hiding panels or unmounting cleanly tears down origin drags.
- Accessible focusable separators (`role="separator"`, correct orientation, `aria-valuenow`, `aria-valuemin`, `aria-valuemax`, `aria-label`, and `aria-controls` linkage) support keyboard adjustments via Arrow keys and Home/End clamping without global keyboard interception that would disrupt terminal typing; rapid keyboard adjustments coalesce into serialized saves.
- Constrained window adaptation (`computeEffectiveSizes`) calculates displayed panel sizes to preserve at least minimum terminal workspace (280px width, 220px height) without mutating or persisting window-constrained, zero, or negative temporary sizes to the backend; restoring window width recovers preferred dimensions naturally.
- Coalesced and serialized layout write coordination compares full snapshot value equality (`isLayoutEqual`) to eliminate redundant IPC calls and circular effect loops; queues only the latest snapshot while a save is in flight without dispatching parallel stale writes; uses returned native clamps without clobbering tabs, active host, or SFTP paths; and handles unmount lifecycle safely.
- Read failures gate layout writes without overwriting stored configurations with guessed defaults, displaying a compact recovery notice with retry action. Failed IPC writes surface non-disruptively with an explicit layout-only retry notice without re-running entire host or session initialization.
- Native workspace layout write-error propagation and confirmed state preservation: `LayoutStore.save` returns a real `Result<WorkspaceLayout, String>`, computing candidate layout with existing clamping, attempting envelope persistence before updating `self.layout`, and returning success only after successful persistence. On storage failure (e.g. failing/full disk, temporary write failure, or replace/sharing lock), the previous confirmed in-memory layout and on-disk stored bytes remain untouched, and the error propagates directly through Tauri `save_workspace_layout` IPC command. Restoring writability enables successful retry without false acknowledgement. In-memory behavior when storage is None is preserved. Test fixture allocation prefers `SHELLAXON_TEST_FIXTURES_DIR` when supplied, otherwise safe system temporary fixtures, creating fresh UUID subdirectories with checked errors and scoped RAII cleanup. Atomic file replace failure is verified using Windows-specific sharing locks (`#[cfg(windows)]`), while temporary write failure verification is portable across platforms.
- First repair pass (PR01–PR05): separates saved preference from constrained displayed dimensions (`displayedSize`) and uncommitted previews, preserving user preference across no-op separator clicks, cancelled drags, hide/navigation/unmount, and window resizing; separators maintain consistent `aria-valuenow` within preference bounds; layout budgeting measures real containers (`workspaceLayoutEl`, `workspaceSplitEl`) accounting for complete chrome (`TOPBAR_HEIGHT = 42`, `TAB_STRIP_HEIGHT = 36`, `TAB_SUBBAR_HEIGHT = 32`, `BANNER_HEIGHT = 32`) and eliminates artificial 1/3 panel fallbacks when panel budget is nonpositive to guarantee terminal minimums; intent-revision coordination (`latestIntentRevision`) cancels obsolete debounce timers when returning to acknowledged snapshots (A → B → A before debounce and while B is in flight), coalesces queued and debounced work to the newest snapshot, applies native clamps only to still-relevant intents, and protects against late disk reads overwriting newer user intent; pointer gesture ownership validates primary pointer (`isPrimary`, `button === 0`), rejects repeated `pointerdown`, blocks conflicting keyboard edits during drag, and scopes body cursor/user-select restoration strictly to the active owner handle; teardown uses collection-owned exact-once awaited unmount and scoped mocks.
- Second repair pass (PR01-R1/R2, PR05-R1, PR03-R1):
  - Early user intent during delayed layout read merges only actually changed fields (e.g. toggling AI panel) with the successful authoritative backend read, preserving untouched native sizes, tabs, active host, valid host paths, and visibility without discarding persisted layout or autosaving guessed metadata.
  - Startup session projection (`list_active_sessions`) completes unconditionally at initialization without connect/command calls, regardless of layout read timing or errors.
  - Monotonic intent and write generations (`latestIntentRevision`, `lastSavedRevision`) across reads and recovery; separate latest desired state from last actual acknowledged clamped snapshot; native clamped results update cache/UI coherently without redundant save loops.
  - Integration test harness tracks deep-copied actual save requests before mock responses, maintains separate acknowledged response list, proves deferred consumption before transitions/settlement, tests reload/read ownership while an older write is active, eliminates conditional navigation assertions, uses central collection-owned exact-once awaited unmount with `try/finally` descriptor restoration, handles zero/unmeasured transitions truthfully, and tests non-primary pointer (`isPrimary: false`) rejection.
- Third repair pass (PR01-R3, PR01-R4, PR05-R2):
  - Per-field local intent and dirty tracking (`isFieldDirty(field)`, `isPathDirty(hostId)`), decoupling mutation ownership from raw snapshot value equality across the full hydration/recovery lifecycle. Returning to defaults still records intent; backend read and native clamp assignments are guarded from being treated as local user edits (`isHydratingLayout`, `isApplyingClamp`).
  - Early user edits made while `list_hosts` is pending before `get_workspace_layout` dispatch (e.g. toggling AI panel) are preserved against backend reads returning defaults/saved values, while applying confirmed stored values to untouched sizes, visibilities, tabs/active host, and host paths without overwriting unrelated saved metadata.
  - Pre-read dirty edits protection: dirty queued edits (acknowledged A=260, B=270 dispatched, queued C=290) are preserved across backend reads returning persisted B before and after B ack, ensuring C remains the latest desired size and serializes its write under strict max concurrency 1 without parallel saves; dirty debounced edits are preserved when a read completes first.
  - Central test cleanup in `panelResizePersistence.test.ts`: exact-once owned awaited unmount, valid typed fallbacks (no null fallback), awaiting owned dispatched async work before restoring mocks, and robust try/finally restoration of exact property descriptors and property absence for pointer/capture/Tauri/ResizeObserver/viewport and ambient body styles in finally.
- Fourth repair pass (PR01-R5, PR01-R6, PR05-R3):
  - Stale read protection after latest save acknowledgement (PR01-R5): Read-start ownership and provenance tracking via `ReadContext` (`readIntentRev`, `startFieldIntentRevs`, `startFieldAckRevs`, `startPathIntentRevs`, `startPathAckRevs`) protect fields from being overwritten by stale read snapshots when saves are confirmed after the read began. In the sequence A=260 -> B=270 dispatched -> C=290 queued, delivering a read response captured at B *after* C is confirmed and acknowledged preserves C=290, retains the acknowledgement cache, maintains the exact request sequence [260, 270, 290] beyond debounce, produces zero rollback writes, and enforces max concurrency 1.
  - Read-failure recovery and fallback ownership separation (PR01-R6): Automatic initialization fallback assignments (`activeHost = hosts[0]`, `sftpLastPaths = {}`, and backend error resets) are guarded under `isHydratingLayout` and synchronized with `lastObservedLayout` so they are never classified as local user edits. On layout read failure followed by retry, saved active host-2, tabs, custom dimensions, and distinct paths are faithfully restored when the user makes no selection, and the first full save preserves them. In contrast, genuine user interactions (clicking a host, selecting a tab, closing a tab) record explicit intent, preserving early user choices against restored backend defaults. Startup read-only `list_active_sessions` projection remains intact with zero auto-connect and zero remote-command calls.
  - Real central cleanup and error propagation (PR05-R3): Mandatory typed fallback suppliers for all deferreds (`WorkspaceLayout` vs `HostItem[]`, eliminating any-cast generic fallbacks); ambient body cursor and user-select styles captured *before* modification and restored to saved nonempty values; `restoreAllCapturedProperties` restores exact descriptors and absence across all records while accumulating errors, attempting all restorations before propagating errors without swallowing exceptions; `runCentralCleanup` extracts central teardown for reuse in `afterEach` and regression tests, proving real dispatched `get_workspace_layout` IPC pending during early test-body assertion failures, exact-once unmount, zero late requests, original nonempty style restoration, and restoration-error propagation without leaving damaged globals.
- Fifth repair pass (PR01-R7):
  - Early user-opened tab retention & hydration merge (PR01-R7): Solves the early tab drop regression where pre-load tab changes were guarded out of intent tracking while `activeHostId` was recorded, leading to hydration replacing user-opened `host-1` with saved `[host-2]` while preserving `activeHostId = host-1`, violating the native active-ID invariant.
  - Distinguishes actual early user-opened and closed tabs from automatic initialization fallbacks; merges stored tabs with locally opened valid hosts in a stable order (`validStoredHosts` then `validLocalHosts`) while preserving explicit selected host and validating active ID membership in `openHostIds`.
  - Tracks explicitly closed tabs (`explicitlyClosedHostIds`) so early closed tabs are never revived upon hydration.
  - Captures deep-copied RAW save arguments at mock IPC dispatch before backend normalization, verifying coherent metadata and acknowledged active/open IDs without backend silent fallback.
  - Replaces optional UI-button branches in recovery tests with mandatory real retry-button assertions and routed clicks.
- Verified with 39 dedicated integration tests in `panelResizePersistence.test.ts` (111 tests across 8 focused suites passed, 554 total frontend tests across 28 files passed), 17 native layout tests in `settings::layout::` (16 portable + 1 Windows-specific sharing lock test) and command boundary tests in `api.rs` (all passed on Windows runner with isolated fixtures), `npm run check` (0 errors, 0 warnings), `npm run build`, and `git diff --check`. Resolves the tracked native layout write-error feedback follow-up; does not claim all native durability, read-error, real desktop or security clearance.

## Host Tool Tab Persistence & Workspace Memory — 2026-10-13

- Restores and persists a single workspace-level host-tool tab selection across collapse/reopen, navigation remount, host switches, and application restart through existing `get_workspace_layout` / `save_workspace_layout` IPC and browser preview fallback.
- Strongly typed and validated six-value field `hostToolTab` (frontend camelCase) / `host_tool_tab` (native snake_case): `sftp`, `ports`, `processes`, `docker`, `snippets`, `tasks` (defaulting to `sftp`).
- Missing legacy fields, unknown strings, empty strings, whitespace, or invalid JSON types fall back strictly for this field to `'sftp'` without discarding valid neighboring layout fields or rejecting stored layouts.
- Preserves native Result-based persistence error propagation, in-memory confirmed state on IO failure, and camelCase / snake_case serde compatibility without emitting duplicate serialized fields.
- Restoring a tool is strictly UI state only: executes zero auto-connect, process termination, container restart, snippet execution, port rule creation, or mutating proposals across all 6 supported tab keys.
- Coordinated through `App.svelte` intent and ack revisions (`fieldIntentRevisions['hostToolTab']`, `fieldAckRevisions['hostToolTab']`), protecting user choice against stale reads with post-read metadata save ordering, coalescing rapid toggles (A -> B -> A) while asserting intermediate activation, serializing concurrent saves (max concurrency 1), and saving the latest selection upon retry after save failure.
- Verified with 16 dedicated integration tests in `src/__tests__/hostToolTabPersistence.test.ts` (including mandatory control assertions, separated settlement/caller consumption, genuine in-flight save teardown with `inFlightSaves === 0`, and error propagation), layout defaults parity tests, and reuses prior validated Windows MSVC native layout (21) and command boundary (1) test results with unchanged native source hashes (no Linux/macOS runtime claim). Retains predecessor ERROR envelope records (TCP streaming timeout, wrapper exit 4) as historical audit artifacts without relabeling or claiming original envelope acceptance, and does not claim full desktop/server/security clearance.

## Remote Log AI Context Attachment & Native Consent — 2026-10-13

- **Native Authoritative Source & Bounded Store (`src-tauri/src/assistant/log_context.rs`)**:
  - Authoritative snapshot IDs are minted exclusively by the native backend in `read_remote_log_tail_impl` after successful SFTP read and post-I/O validation. Arbitrary frontend log registration or raw client log text submissions are prohibited from creating valid snapshot provenance.
  - Native in-memory store (`LogSnapshotStore`) bounds snapshot count (16 entries), enforces a 300s TTL with automatic pruning on store/fetch, oldest-created capacity eviction, and extracts the newest sanitized tail clamped to <= 4096 UTF-8 bytes and <= 50 lines total (including marker). Redaction via `redact_and_limit_context` occurs strictly before excerpt tail selection to protect against multiline secret boundary leakage.
  - Eligibility cap enforcement: reads with raw bytes exceeding the shared redactor chunk output cap (32 KiB) or where redaction indicates truncation are marked explicitly ineligible (`ineligible_exceeds_redactor_limit` / `ineligible_redaction_truncated`), returning no attachable snapshot ID while keeping raw viewer response compatible. Eligible reads under 32 KiB preserve the true newest tail sentinel within 500 lines.
  - Excludes sensitive files (private keys, certificates, credentials, history, shells) from attachment.
  - Nonsecret configuration fingerprinting (`compute_provider_config_fingerprint`) uses exact IEEE-754 bit serialization (`temp_bits:{:08x}`) for float parameters to prevent legal parameter collision, binding approvals to canonical SHA-256 of outbound destination, model, timeout, generation params, and API key presence.
  - Approval tokens are cryptographically random UUID nonces with a 300s TTL capped to snapshot source expiry, bound to snapshot ID, host ID, session ID, session generation, draft digest (SHA-256), conversation ID, provider ID, and provider configuration fingerprint.
  - Approvals are strictly single-use and consumed atomically upon send dispatch; parallel replay attempts or delayed configuration mutations reject immediately with runner dispatch count 0.

- **Explicit Compact UI & Consent Lifecycle (`RemoteLogPanel.svelte`, `AiAssistantPanel.svelte`, `App.svelte`)**:
  - Real connected log views feature an unobtrusive '加入 AI 上下文' action (`btn-stage-ai-context`). Selection carries only opaque snapshot ID and safe metadata, reveals the assistant panel, preserves non-empty typed user drafts, and sets a neutral analysis draft only if the input is empty without pasting raw log text into the prompt.
  - Authoritative excerpt metadata (`sanitizedExcerptBytes`, `sanitizedExcerptLines`, `excerptTruncated`, `redactionCount`, `sourceTimestampUtc`) is preserved and rendered on both the staged log badge and the approval confirmation modal.
  - Staging does NOT trigger auto-send. Existing queued prompt dispatchers (`dispatchAiPrompt` / `pendingAiPromptQueue`), `sendPrompt`, `deferredPrompt`, and `handleRetry` are strictly guarded from auto-dispatching attached logs while a log context is staged.
  - Independent monotonic log selection revisions (`logSelectionRevision`) and draft revisions (`draftRevision`) guard late callback completion: old L responses cannot clear newly selected N contexts, re-selected L intents, or modified drafts; host switches (including A-B-A roundtrips) and component unmount never execute callbacks in mismatched views.
  - Complete effective configuration snapshots (`InflightConfigSnapshot`) and credential revisions are verified synchronously with fresh `Date.now() / 1000`; same-ID mutations (endpoint, model, generation params, credentials) revoke approved tokens immediately on the frontend without waiting for backend rejection.
  - Send is locked (`activeError: 包含远端日志快照的提问必须先审查并确认`) until the user opens the context management modal and explicitly confirms via '确认使用此日志上下文' (`btn-confirm-log-context`).
  - Draft edits, provider updates, conversation changes, and session disconnects immediately invalidate approval and confirmation, requiring a fresh preview.
  - Closes/cancels without confirmation leave the snapshot staged but unconfirmed; manual preview refresh invalidates prior approval.
  - Send errors preserve originating draft and attachment with revoked approval, preventing unconfirmed retry dispatch.

- **Truthful Prompt Assembly & Defense-in-Depth (`context.rs`, `api.rs`)**:
  - Context assembler labels attached logs as untrusted diagnostic data (`[远端日志快照: <canonical_path>]`) rather than system instructions or execution authorities.
  - Combined truthful redaction counting reports snapshot redactions plus assembly redactions.
  - Strict equality for conversation host matching is restored in `api.rs`: requests without a host cannot access host-owned conversations. Empty-host pure global chat and selected-host sessionless chat are preserved.
  - Terminal-only preview functions without requiring a configured AI provider API key. Blank snapshot IDs in preview requests fail closed.
  - Pre-dispatch defense checks fail closed on log presence before demo mode or fallback branches, re-verifying host existence, session generation, connected status, and configuration fingerprint immediately before runner invocation. Re-redaction and byte bounding are applied before final runner dispatch as defense-in-depth; if altered, send fails closed.
  - Backward compatibility is maintained for pure chat, terminal buffer toggles, and demo chat flows without requiring log tokens or breaking existing callers.

- **Verified with Dedicated Test Suites**:
  - Frontend integration: `src/__tests__/recentHostHistory.test.ts` (10 tests covering "最近" tab filter showing only successfully connected hosts, chronological ordering across groups, search composition, truthful empty/loading states, error retry without affecting other tabs, delete cleanup, and App E2E integration without auto-connect). Full frontend suite: 613 tests across 31 files passing.
  - Frontend remote log AI context integration: `src/__tests__/remoteLogAiContext.test.ts` (32 tests covering staging without auto-send, draft preservation, neutral draft prefill, raw log exclusion, preview redaction, unreviewed send locking, explicit user confirmation, invalidation on draft edit / provider change / session disconnect, prompt queue isolation, failed send lifecycle, expired snapshot status, late IPC race with removal/reselection/new attachment/edited draft/host roundtrip/unmount disposal with active unhandled rejection listeners, same-ID config mutation revocation, preview configuration identity under same-ID deferred reloads, reactive valid-to-expired fake clock transitions with zero IPC send blocks, typed deferred IPC lifecycle with real central cleanup helper parameterizing genuine pending read/preview/send deferreds, helper-owned exact-once unmount, completion identity and error provenance retention without swallow, fake timer disposal, exact property-descriptor and absence restoration, and early test-body failure recovery).
  - Native recency store tests: `src-tauri/src/hosts/recency.rs` (6 tests covering fresh deserialization as empty without demo fixtures, persistence and reload, unknown/deleted host pruning, deduplication and tie-breaking, corrupted file recovery state, and write failure rollback preserving active sessions).
  - Native recency API and connection integration tests: `src-tauri/src/api.rs` (5 tests covering empty recency on startup and persistence on connection, chronological ordering and tie-breaking, stale out-of-order rollback prevention, deletion cleanup, and demo connection recency recording without reuse bump). Total 28 native tests in `hosts` scope and 8 recency-focused unit/integration tests passing.
  - Native store unit tests: `src-tauri/src/assistant/log_context.rs` (16 tests covering bounded capacity with oldest-created eviction, TTL expiry pruning, redaction before excerpt selection, <= 32 KiB redactor chunk cap, sentinel tail preservation within 500 lines limit, multi-byte UTF-8 boundary slicing, sensitive path exclusions, subtle f32 temperature bit fingerprinting distinguishing values colliding under four decimals like 0.70001 vs 0.70002, token issuance, approval expiry capped to snapshot source, atomic consumption, and replay rejection).
  - Native context tests: `src-tauri/src/assistant/context.rs` (5 tests covering truthful markers, redaction, terminal buffer isolation, and defense-in-depth clean text).
  - Native command boundary tests: `src-tauri/src/api.rs` (19 tests covering provenance reader seam, post-blocking consume linearization point validation with delayed mutation hook, concurrent valid token execution, conversation ownership and mismatch rejection, deleted host, session disconnect/generation change invalidation, blank/missing token rejection, terminal option mismatch, late boundary transition, parallel race single-runner guarantees, and backward compatibility without logs).
  - Standalone preview validations: `test_terminal_only_preview_without_ai_key_succeeds` (1 test) and `test_preview_ai_context_rejects_blank_snapshot_id` (1 test).
  - Testing scope note: Verification performed using isolated in-memory test doubles, mock IPC, and fresh offline Vitest test suites (603 tests across 30 files passing) alongside reused Windows-native Cargo test evidence from job 04 with matching native source hashes (no cargo execution this run, no live SSH host credentials, operating system key stores, external AI provider endpoints, live desktop sessions, or full security scan claimed). Historical job 04 normalized ERROR envelope retained as audit record.

## Recent Host History & Wait/Stop Hook Recovery (Extra Repair Pass) — 2026-10-15

- **Wait/Stop Hook Correctness & Owned Claims (`.codex/hooks/agy_wait_stop.py`, `.agy-orchestration/test_agy_wait_stop.py`)**:
  - Preserved same opened Win32 handle and exact registered FILETIME string path.
  - Legacy ISO timestamp conversion replaced with pure integer UTC delta arithmetic (`EPOCH_DIFF_TICKS = 116_444_736_000_000_000`) and exact 7-digit fractional-second parsing, eliminating floating point inaccuracies and guessed tolerances. Insufficient fractional precision (<7 digits) or malformed timestamps are rejected truthfully with unverifiable status.
  - Non-clobbering owned claims for quarantine and consumption: `_quarantine_malformed` claims malformed registrations into unique owned paths, verifies captured bytes, and archives to non-clobbering paths (`active.malformed.json`, `active.malformed.1.json`), preserving older evidence byte-for-byte and never touching replacement registrations.
  - Normal registration consumption uses unique owned claims (`.active.claim.notified.<uuid>.json`) without check-then-delete by mutable pathname, preserving older notification evidence (`{job_id}.notified.1.json`) and protecting newer active registrations from deletion on interleaved arrival.
  - Kernel wait handles are reliably closed in `finally`.
  - Tested with 22 unit tests in `.agy-orchestration/test_agy_wait_stop.py` using synthetic fixtures and injected Win32 doubles; no live `active.json` mutations or process termination.

- **Native Recency Transactionality & Capacity Capping (`src-tauri/src/hosts/recency.rs`)**:
  - Full transactional memory rollback in `record_success`: snapshots `prior_records` and restores all affected records if `persist()` fails, guaranteeing no loss of evicted confirmed records at full capacity.
  - Enforces deterministic `MAX_RECENT_HOSTS = 2000` truncation and canonical trimmed IDs on load.
  - Preserves acknowledged in-memory records upon disk read errors during reload.
  - Unit test `test_write_failure_preserves_last_confirmed_state_at_capacity` exercises actual capacity (2000 records) eviction, forced isolated filesystem failure, asserts both in-memory state and acknowledged disk bytes remain unchanged byte-for-byte, and validates clean writability recovery and retry. 8 unit tests in `src-tauri/src/hosts/recency.rs` passing.

- **Successful Connection Ownership & Linearization (`src-tauri/src/api.rs`, `src-tauri/src/session/manager.rs`)**:
  - Unified short ownership and commit boundary in `qualify_and_record_recent_connection`: acquires guards in order `hosts_being_deleted` -> `hosts` -> `recent_hosts` -> `SessionManager::with_active_session` and holds ownership guards through recording, preventing host deletion, reconfiguration, or session generation changes from slipping between validation and commit.
  - `list_recent_hosts_impl` holds `hosts` guard across snapshotting, reload, prune, and listing, eliminating the interleaving where a concurrent writer saves/qualifies a new host while a stale reader prunes it.
  - Atomic removal in `delete_host_with_report_impl` removes configuration from `hosts` and `recent_hosts` under consistent lock ordering.
  - Tested with deterministic interleavings in `test_qualify_and_recency_deterministic_interleavings` using real production shared helpers (session disconnect before commit, session reconnection/superseded generation, reader-writer prune serialization, and deletion). 8 recency-related tests in `src-tauri/src/api.rs` passing.

- **Truthful Read-Error Retry (`src-tauri/src/api.rs`)**:
  - Truthful bounded recovery in `list_recent_hosts_impl`: retries `reload_from_storage()` upon retry when `has_load_error()` is true, and calls `prune_unknown_hosts(&known_ids, now)`. Retains acknowledged state on failure; clears load error only upon real recovery.

- **Frontend Loading & Lifecycle (`src/components/ConnectionManager.svelte`, `src/__tests__/recentHostHistory.test.ts`)**:
  - `ConnectionManager.svelte` composes `effectiveIsLoadingRecent || isLoadingHosts` to avoid showing a false empty state while host inventory is pending.
  - Skips redundant initial child `listRecentHosts()` query when parent `recentEntries` is provided.
  - `recentHostHistory.test.ts`: Exact-once awaited disposal tracking (`safeMount` / `safeUnmount`), preservation of cleanup error provenance, and faithful restoration of original mocked property descriptors on `window`. Added pending recent-read unmount regression test and newest-request-first/old-late out-of-order resolution regression tests with owned deferred settlement (13 tests passing).
  - Vitest test suite: 616 tests across 31 files passing (`npm.cmd test`).
  - Python wait stop tests: 22 unit tests passing (`python -B .agy-orchestration/test_agy_wait_stop.py`).
  - Native focused Cargo tests: 16 passing tests in focused recency/api suite (8 in `hosts::recency::tests`, 8 in `api::tests` recency-related).
  - Scope boundaries: Frontend JS DOM/IPC tests are in-memory/mock IPC suites and do not represent live desktop SSH E2E. The current repair pass does not claim production release approval, full native test suite execution, or security clearance.

## Recent Host History & Wait/Stop Hook Recovery (Repair Pass 09) — 2026-10-20

- **D1: Compatible Session Lock Hierarchy (`src-tauri/src/session/manager.rs`)**:
  - Eliminated circular wait between `with_active_session` (`sessions.read` -> `session_generations.read`) and PTY EOF / disconnect callbacks (`session_generations.write` -> `sessions.write`).
  - Enforces uniform, unidirectional lock hierarchy `sessions` -> `session_generations` across all directly interacting sites: guarded validation (`with_active_session`), PTY EOF actor callback, `disconnect_session`, and connect-commit.
  - Added bounded deterministic real-lock regression test `test_session_lock_hierarchy_deterministic_interleaving_and_no_deadlock` joining all threads on all test paths. 9 manager tests passing.

- **D2: Actual Guarded Recency Commit (`src-tauri/src/api.rs`)**:
  - Moved `record_success` directly inside the `with_active_session` validity boundary in `qualify_and_record_recent_connection`.
  - All guards (`hosts_being_deleted`, `hosts`, `recent_hosts`, `sessions.read`, `session_generations.read`) are held simultaneously during history recording, preventing disconnect, reconnection, or generation bumps from occurring between validation and recency commit.
  - History persistence errors remain history-specific and never falsify successful SSH connections.
  - Upgraded `test_qualify_and_recency_deterministic_interleavings` with multi-thread Tokio runtime and controlled handshakes forcing true concurrency against real session disconnect and recency prune boundaries. 17 recency-related tests passing.

- **D3: Original Raw Byte Capture & Non-Clobbering Archives (`.codex/hooks/agy_wait_stop.py`, `.agy-orchestration/test_agy_wait_stop.py`)**:
  - Captures original raw bytes once and parses that exact snapshot; avoids re-reading mutable active path on decode/parse error.
  - Valid replacement registrations arriving during `json.loads` or claim inspection are preserved intact and never quarantined.
  - Replaced all destructive `os.replace` fallbacks with `_move_non_clobbering`, retrying on `FileExistsError` to preserve prior archives and displaced registrations.
  - Unreadable owned claims are preserved under `active.unreadable.json` rather than unlinked.
  - 26 tests passing in `.agy-orchestration/test_agy_wait_stop.py` covering real parse-boundary replacement injection, archive collision, restoration race, and unreadable claim preservation.

## Recent Host History & Wait/Stop Hook Recovery (Repair Pass 10) — 2026-10-20

- **F1: Resolution of Global Lock Cycle across Host-Key Confirmation and PTY EOF (`src-tauri/src/session/manager.rs`)**:
  - Eliminated the global lock cycle between host-key confirmation (`revalidate_and_persist_challenge`) and real PTY EOF / disconnect closure.
  - `revalidate_and_persist_challenge` now acquires `sessions.write` before `session_generations.read`, enforcing a uniform global lock order (`sessions` -> `session_generations`) across all directly interacting sites.
  - Host-key fingerprint persistence via `KnownHostsStore::trust_host_key` occurs while holding both `sessions.write` and `session_generations.read`, maintaining unbroken challenge validity without dropping generation protection.
  - Extracted shared private helper `handle_pty_eof_closure` unifying production PTY EOF teardown with compatible lock ordering (`sessions.write` -> `session_generations.write` -> `pty_actors.write`).

- **F2: Real, Bounded Concurrency Regressions (`src-tauri/src/session/manager.rs`, `src-tauri/src/api.rs`)**:
  - Replaced arbitrary sleeps with deterministic synchronization handshakes at actual shared production lock boundaries.
  - Introduced `JoinGuard` RAII guards ensuring all worker threads are joined cleanly on every failure and timeout path.
  - Added observable lock order regression tests in `manager.rs`: `test_challenge_confirmation_and_pty_eof_lock_order_handshake` and `test_pty_eof_preempts_concurrent_challenge_confirmation` proving `sessions.write` precedes `session_generations.read` across distinct hosts/sessions and verifying EOF preemption.
  - Added minimal private test seam `TEST_QUALIFY_COMMIT_PROBE` in `api.rs` enabling tests to force genuine snapshot/prune overlap and verify that concurrent disconnects cannot slip into an unguarded validation-to-record gap.

- **F3: Truthful Quarantine and Archive Outcomes (`.codex/hooks/agy_wait_stop.py`, `.agy-orchestration/test_agy_wait_stop.py`)**:
  - `_move_non_clobbering` and `_quarantine_malformed` return structured outcome types (`MoveOutcome`, `QuarantineOutcome`) propagating actual operation status, destination/retained paths, and OS errors.
  - Distinguishes successful quarantine, preserved replacement registrations, unreadable/unrestorable claim evidence, and failed moves without claiming "Quarantined" when moves fail.
  - 30 tests in `.agy-orchestration/test_agy_wait_stop.py` passing, including synthetic move failures, replacement preservation, unreadable claims, and unrestorable displacements.

## Recent Host History & Test Lifecycle Recovery (Repair Pass 12) — 2026-10-21

- **R1: Factual Lock & Qualification Boundary Observation (`src-tauri/src/api.rs`, `src-tauri/src/session/manager.rs`)**:
  - Bound minimal private cfg(test) observation seam `TEST_RECENCY_COMMIT_PROBE` directly to the shared actual commit call `commit_recent_host_record` rather than a pre-commit callback, verifying that `sessions` and `recent_hosts` lock guards are actively held during `record_success`.
  - Added regression test `test_recent_hosts_qualification_fails_if_commit_outside_active_session_guard` demonstrating that calling commit outside `with_active_session` drops read guards and exposes a check-to-write gap.
  - Reader (`list_recent_hosts_impl`) and disconnect (`disconnect_session`) contenders observably signal attempted operation invocation before the writer releases its lock guard, verifying active lock contention rather than an uncoordinated spawn-and-release race.

- **R2: Test Lifecycle Ownership, Poison Containment, and Process Boundary Isolation (`src-tauri/src/session/manager.rs`, `src-tauri/src/api.rs`)**:
  - In `manager.rs`, `JoinGuard` bounds thread joins without detaching native threads prematurely, factually acknowledging that native OS threads synchronously blocked in `std::sync` primitives cannot be cancelled from within the same process.
  - In `api.rs`, `TokioTaskGuard` bounds abort completion awaiting, preventing unbounded hangs when tasks block synchronously in `std::sync` locks.
  - `ProbeGuard` resets probes (`TEST_QUALIFY_COMMIT_PROBE`, `TEST_RECENCY_COMMIT_PROBE`, `TEST_LIST_RECENT_HOSTS_ATTEMPT_PROBE`) using safe mutex lock recovery (`into_inner()`), avoiding secondary double-panics while unwinding through poisoned mutexes.
  - `OwnedTestChild` isolates unavoidable blocking, deadlock, and timeout regressions at the process boundary using the current test executable with exact scenario selectors. The parent process retains the actual OS child process handle, captures labeled output (`[test-child]`), drains pipe readers, and reaps the child on completion, timeout, panic, or drop.
  - Four regressions verify the implementation: normal completion; probe assertion/panic and poison containment; intentionally blocked child timeout with direct handle termination and reaping; and upper-level early-return/drop cleanup.
  - Factual test counts derived from named logs: `recen` gate executes 22 passed tests (13 API recent-history tests + 8 recency store tests + 1 assistant conversation test) and 1 ignored owned child runner; `session::manager` executes 11 tests; `confirm_host_key_trust` executes 3 tests. Total unique passed native tests: 36.

- **R3: Terminal Notification Archive/Restore Outcome Propagation (`.codex/hooks/agy_wait_stop.py`, `.agy-orchestration/test_agy_wait_stop.py`)**:
  - `_archive_terminal_registration` propagates structured `ArchiveOutcome` with truthful status, actual retained claim or displaced path, and OS errors to the stop hook response reason.
  - Preserves all collision/replacement evidence, unreadable claims, and displaced registrations without unlinking unknown evidence.
  - 34 pure-temporary handler tests passing in `.agy-orchestration/test_agy_wait_stop.py` covering failed notification archive moves, unrestorable claim failures, displaced replacements, and failed initial claims.

## Concurrency Test Process-Boundary Containment & Cleanup Verification (Repair Pass 13) — 2026-10-21

- **C1: Concurrency Isolation Routed to Process Boundary (`src-tauri/src/session/manager.rs`, `src-tauri/src/api.rs`)**:
  - Connected all four original risky concurrency tests into `OwnedTestChild` process isolation, eliminating direct thread/Tokio-runtime execution from the parent test process:
    1. `session::manager::tests::test_session_lock_hierarchy_deterministic_interleaving_and_no_deadlock`
    2. `session::manager::tests::test_challenge_confirmation_and_pty_eof_lock_order_handshake`
    3. `session::manager::tests::test_pty_eof_preempts_concurrent_challenge_confirmation`
    4. `api::tests::test_qualify_and_recency_deterministic_interleavings`
  - Preserved original public test names, production calls, concurrency handshakes, guard assertions, and final state assertions. Extracted original test bodies into private single-source test helpers and executed them inside exact child scenarios with per-case completion markers (`TEST_SESSION_LOCK_HIERARCHY_BODY_COMPLETED`, `TEST_CHALLENGE_EOF_LOCK_ORDER_BODY_COMPLETED`, `TEST_PTY_EOF_PREEMPTS_CHALLENGE_BODY_COMPLETED`, `TEST_QUALIFY_INTERLEAVINGS_BODY_COMPLETED`).
  - Child handles the async API qualification test with its own multi-threaded runtime (`multi_thread, worker_threads = 2`), preventing nested runtimes while ensuring parent test runner is not subject to non-cooperative thread or runtime shutdown hangs.
  - Dedicated scenario runners (`test_session_manager_child_scenario_entry`, `test_recent_hosts_child_scenario_entry`) are marked `#[ignore]`, preventing recursion or unintended test execution in normal test suite runs.

- **C2: Bounded Readiness Signaling & Cleanup Receipt Verification (`src-tauri/src/session/manager.rs`, `src-tauri/src/api.rs`)**:
  - Replaced arbitrary timing in blocked child and early drop regressions with explicit readiness signals (`[CHILD_READY]`), emitted only after the child reaches its intended blocked state (blocking inside `TEST_RECENCY_COMMIT_PROBE` during the actual production qualification call while holding lock guards).
  - Introduced retained `CleanupReceipt` on `OwnedTestChild`, populated only after actual child OS handle termination (`child.wait()`) and owned stdout/stderr pipe reader threads have completed joining (`stdout_thread.join()`, `stderr_thread.join()`).
  - `test_recent_hosts_child_lifecycle_early_return_drop` asserts pre-drop non-reaped state, observes child readiness signal, drops the child handle, and verifies post-drop completion of process reaping and pipe draining via `CleanupReceipt`. Disabling Drop cleanup causes this regression to fail deterministically.
  - Test diagnostics captured from child processes are prefixed with `[test-child:...]` to prevent double-counting or outer test parser confusion.
  - Native test counts: 11 passed in `session::manager` (+ 1 ignored scenario runner); 22 passed in `recen` (+ 1 ignored scenario runner); 3 passed in `confirm_host_key_trust`. Total 36 unique passed native tests and 2 ignored runners.

## Isolated Trial Profile Bootstrap (--isolated-trial) — 2026-10-22

- **P1: Native Profile Parsing & Fail-Closed Path Validation (`src-tauri/src/runtime_profile.rs`, `src-tauri/src/lib.rs`)**:
  - Implemented `parse_launch_args` accepting exactly `--isolated-trial <DIR>` or `--isolated-trial=<DIR>`. Multiple occurrences, missing directory values, relative paths, empty values, or malformed flags fail closed with a clear error without side effects or falling back to production.
  - Path safety checks reject filesystem root directories, user profile roots (`USERPROFILE` / `HOME`), Windows system folders (`SystemRoot`, `WinDir`), the default application data directory (`%APPDATA%\shellaxon`), and the workspace repository root. Component-based comparison avoids false prefix collisions.
  - Symlink and reparse point checks recursively inspect every existing path ancestor and child entry using safe filesystem metadata attributes, rejecting non-regular junction/reparse points.
  - Structure provisioning ensures `<DIR>/data`, `<DIR>/staging`, and `<DIR>/webview2` subdirectories with a persistent profile marker file (`.shellaxon_isolated_trial_profile`). Non-empty target directories lacking the marker or containing unexpected foreign contents are rejected to prevent adopting or overwriting foreign user directories. Marker version and normalized profile directory binding are strictly validated.

- **P2: State & Storage Boundary Segregation (`src-tauri/src/api.rs`, `src-tauri/src/session/manager.rs`, `src-tauri/src/session/sftp.rs`)**:
  - `AppState::try_for_profile(Some(&profile))` initializes `StorageManager` rooted at `<DIR>/data`, an isolated `InMemorySecretStore`, and custom staging at `<DIR>/staging`.
  - Normal production mode retains OS Keyring (`OsKeyringSecretStore`) and default directories without regressions.
  - `SessionManager::try_new_with_staging` and `SftpManager::try_new_in` inject the trial staging root, bypassing the shared production staging directory and avoiding startup sweeps of production staging files.
  - `local_data_inventory_impl` queries the active `state.storage.base_dir()` instead of hardcoded default paths.
  - Read-only IPC command `get_runtime_profile_status` returns `RuntimeProfileStatus` with launch mode, profile root path, and `memory_only_credentials` flag.

- **P3: Pre-Window WebView2 Context Configuration (`src-tauri/src/runtime_profile.rs`, `src-tauri/src/lib.rs`)**:
  - `configure_trial_window_context` intercepts window definitions before Tauri window instantiation, appending `[Isolated Trial]` to window titles and setting `create = false` on auto-created windows.
  - In `run_with_args`, `.setup()` uses `WebviewWindowBuilder::from_config(...).data_directory(profile.webview2_dir().to_path_buf()).build()` to bind the WebView2 user-data directory to `<DIR>/webview2` before any webview instance runs.

- **P4: Truthful Frontend Indicator & Credential Lifetime UI (`src/App.svelte`, `src/components/`)**:
  - `TopBar.svelte` renders an `[data-testid="isolated-trial-badge"]` ("独立试验 (Isolated Trial)") badge in trial mode, a pending badge while detecting profile status, and a fail-closed error badge if profile status retrieval fails.
  - `ConnectionManager.svelte` renders a prominent `[data-testid="trial-credential-pill"]` ("仅当前运行内存有效 (退出即销毁)") chip, replaces OS keyring labels with memory-only indicators for password, private key, and passphrase fields, and initializes with an empty host list. In pending and error states, credential text remains strictly neutral without affirmative OS Keyring protection claims.
  - `SettingsModal.svelte` renders `[data-testid="provider-security-chip"]` warning that provider API keys reside strictly in memory and will be destroyed upon application exit. Displays neutral text when pending or unverified.
  - Clean empty workspace: no auto-connect or demo fixture importation occurs during trial profile startup. Unmount guards ensure asynchronous profile resolution does not trigger workspace reads on dead instances.

- **P5: Test Gates & Regression Proof**:
  - Reused Historical Native Test Evidence: Rust unit tests in `src-tauri/src/runtime_profile.rs` (18 focused tests) and IPC registration drift guard (`test_tauri_ipc_registration_drift_guard`, 1 test) are reused as HISTORICAL evidence under frozen full source SHA-256 (`40C4683AC9863A47A6D52F472AE11C2394F4BAD8EB650989BADB4E6E4206DB00`) and production prefix SHA-256 (`EE225A4D3479B17EBCCDA05970C955FAD180089632F7C22B83D16333347A3450`), alongside production cargo-check (`isolated-trial-profile-bootstrap-repair-20261022-03.attempt-2.verification-receipt.json`). No Cargo invocations or Rust rebuilds were executed during this closeout pass.
  - Frontend Vitest suite in `src/__tests__/isolatedTrialProfile.test.ts` (11 focused tests passing): trial badge rendering, credential pills, memory-only warnings, pending/error neutral presentation, no-connect/no-provider spies during startup, unmount callback isolation, TestCleanupTracker pending completion and disposer failure reporting with auto-settled deferreds, safeMount/safeUnmount actual disposal lifecycle wrappers with guaranteed real Svelte disposal across controllable pending completion, controllable rejection, natural svelte unmount, and assertion-failure paths, and executeLifecycleTeardown falsy/normal error propagation, pending owned work awaiting with guaranteed finalization, delayed failure propagation, and exact native globals descriptor restoration.
  - Full Frontend Suite: 627 passed tests across 32 test files (`npm.cmd test -- --run`), fresh typecheck (`npm.cmd run check`, 0 errors, 0 warnings), fresh build (`npm.cmd run build`).
  - Process Safety, Truthful Accounting & Guarded Cleanup Consumer: runner consumer regression testing actual `Invoke-GuardedCleanupWorkflow` path, proving live/mismatched process refusal prohibits all deletion calls, retains outputs, records non-PASS outcome, preserves prior gate errors, completes full inventory before first deletion, truthfully separates planned inventory from completed deletions/bytes (refusal = 0, partial = exact deleted only), receipt-write failure propagation to non-PASS/nonzero, regression finalizer refusal propagation, and completed owned processes cleanly permit cleanup.
  - Non-Executed Boundaries & Partition Semantics: Local trial profile partitioning and memory-only credentials provide local storage separation and ephemeral secret lifetimes, but do not constitute an operating system sandbox or network containment boundary. Verification is strictly bounded to offline unit tests, TypeScript typechecking, static build gates, and guarded runner consumer regressions. Actual desktop application launch, WebView2 runtime creation, installer execution, live SSH connections, real external AI provider calls, and final security scans are NOT_RUN. Note that the existing accepted binary in `output/trial-20261022-01` is an earlier build baseline and does not contain the `--isolated-trial` feature.

## Connection Feedback & Review Presentation Hardening — 2026-10-28

- **CF1: Authoritative Session Indicator Derivation (`src/components/ConnectionManager.svelte`, `src/services/connectionPresentation.ts`, `src/App.svelte`)**:
  - Wired read-only `sessions`, `hostLifecycles`, and `pendingHosts` into `ConnectionManager`.
  - Discarded stale reliance on persisted `HostItem.status === 'online'`; all status indicator dots and tooltips are now derived dynamically from authoritative session and lifecycle summaries.
  - Hosts with no live session or unknown state render as neutral/unconnected (`idle`, gray dot, title `未连接`), while active connected sessions render green (`connected`, `status-online`, title `已连接` or `已连接 (演示)` for demo hosts). Disconnects, clean exits, nonzero exits, and errors immediately clear the green state. Grouped, recent, and favorite views agree consistently across both selected and non-selected hosts.

- **CF2: Understandable Lifecycle & Disconnect Presentation (`src/components/TerminalPanel.svelte`, `src/components/HostTabBar.svelte`, `src/services/tauriClient.ts`, `src/services/connectionPresentation.ts`)**:
  - Replaced raw internal transport error codes (specifically `channel_stream_ended`, `connection reset by peer`, `broken pipe`, etc.) as the primary display text with short, understandable Chinese status explanations (e.g. `通道数据流中断`, `连接被对端重置`).
  - TerminalPanel renders primary heading in clear Chinese with safe, bounded technical disclosure (`技术原因: channel_stream_ended`) and functional reconnect affordance.
  - Tab badges and subheader status badges display bounded status text (`异常断开: 通道流中断`) with technical details confined to tooltips. All data semantics (`kind: 'abnormal_disconnect'`, `isBenign: false`, exit status, EOF classification, error messages) remain frozen and unmodified.

- **CF3: Accurate SFTP File Operation Review Wording (`src/components/OperationReviewDialog.svelte`)**:
  - Distinguishes remote file operations (e.g. `sftp:upload`) from remote command executions based strictly on native reviewed capability and target, without relying on unvalidated frontend drafts.
  - Labels non-demo targets truthfully as "远程主机 ({hostId})" rather than claiming they are necessarily production systems.
  - Replaced blanket "不可逆" / "以远程命令实际执行" warnings with accurate file-transfer descriptions ("受控 SFTP 通道执行文件写入或变更"), while retaining full reviewed targets, HIGH risk rating, single-use digest bindings, and the mandatory OS-confirmation step.

- **CF4: Verification & Quality Evidence**:
  - Frontend Vitest suite: 647 passed tests across 33 test files (`npm.cmd test`), including new `src/__tests__/connectionFeedbackPresentation.test.ts` (15 tests) and updated suites (`terminalLifecycleFeedback.test.ts`, `operationReviewDialog.test.ts`, `hostManagement.test.ts`, `recentHostHistory.test.ts`).
  - Svelte/TypeScript static check (`npm.cmd run check`): 0 errors, 0 warnings.
  - Build gate (`npm.cmd run build -- --outDir ...`): verified and cleaned per AGENTS.md rules.
  - Boundaries: Verification is bounded to JSDOM/mock frontend tests; does not constitute a packaged desktop end-to-end run or security clearance. Packaged release binaries remain frozen.

### Focused Repair Pass (connection-feedback-ux-20261028-02) — 2026-10-28

- **CF-R1: Closing Label Priority Consistency (`src/services/connectionPresentation.ts`)**:
  - Prioritized `isPendingClosing` over `isPendingConnecting` so manager dot title (`断开中...`), tab badge label (`断开中...`), subheader badge label (`断开中...`), and tooltip (`正在断开连接...`) consistently describe the closing state. Preserves underlying normalized kind and session status semantics without native or IPC modifications.
- **CF-R2: Presentation Host Ownership Enforcement (`src/services/connectionPresentation.ts`)**:
  - Added `getAuthoritativeSession(hostId, sessions)` enforcing `session.hostId === hostId`. Foreign sessions keyed under mismatched host IDs are discarded, preventing green dot indicators, lifecycle transitions, error badges, or Demo notices from leaking across hosts.
- **CF-R3: Accurate Read-Only vs SFTP Mutation Review Copy (`src/components/OperationReviewDialog.svelte`)**:
  - Categorized capabilities into `file_read`, `sftp_mutation`, `remote_command`, and `unknown`. Native read-only operations (`file:read`) display truthful read-only notices ("远程文件读取警告", "只读读取") without mentioning SFTP transports or file modifications. Mutating SFTP capabilities (`sftp:*`) retain dedicated upload/mutation warnings. Unknown capabilities receive neutral review wording. Zero approvals trigger on component mount.
- **CF-R4: Dynamic Regression Proof & Disposal Architecture**:
  - Created `ConnectionFeedbackHarness.svelte` fixture with reactive `$state` props to prove live dynamic status transitions in `hostManagement.test.ts` and `recentHostHistory.test.ts` without component remounts.
  - Replaced optional element clicks (`?.click()`) with required element assertions.
  - Added mounted `App.svelte` integration test with routed UI and mock IPC terminal events (`emitMockTerminalState`) proving dynamic host list indicator transitions without synthetic helper workarounds.
  - Enforced guaranteed awaited Svelte unmount (`await unmount(instance)`) and async settlement in `afterEach` across all 5 affected test suites.
- **CF-R5: Test Counts & Verification Evidence**:
  - Full Frontend Suite: 653 passed tests across 33 test files (`npm.cmd test -- --run`).
  - Five affected suites (131 tests passing): `connectionFeedbackPresentation.test.ts` (19 tests), `operationReviewDialog.test.ts` (18 tests), `terminalLifecycleFeedback.test.ts` (61 tests), `hostManagement.test.ts` (19 tests), `recentHostHistory.test.ts` (14 tests). (Note: Earlier 02 documentation erroneously listed 20 terminal, 45 host, and 29 recent tests; the actual verified per-file test counts were 61, 19, and 14 respectively. Additionally, disposal error swallowing and untracked instances in newly added cases remained to be addressed in 03).
  - Static typecheck (`npm.cmd run check`): 0 errors, 0 warnings.
  - Scoped verification build (`npm.cmd run build -- --outDir .agy-worker-state/connection-feedback-ux-20261028-02.frontend-dist`): verified and cleaned per AGENTS.md rules.
  - Packaged binaries, target backups, and historical evidence preserved; verification bounded to JSDOM/mock frontend environment.

### Closeout & Final Repair Pass (connection-feedback-ux-20261028-03) — 2026-10-28

- **CF-C1: Strict Authoritative Host Identity Presentation (`src/services/connectionPresentation.ts`)**:
  - Replaced truthiness-based check with exact identity matching in `getAuthoritativeSession`: `if (!s.hostId || s.hostId !== hostId) return undefined`.
  - Empty (`hostId: ''`), missing/undefined, or mismatched host IDs render neutrally as `idle` (gray dot, `未连接`), preventing false connected/green indicators while matching current sessions retain all closing, exit, and EOF behaviors.
  - Added focused unit tests in `connectionFeedbackPresentation.test.ts` verifying empty and missing host identity neutrality.

- **CF-C2: Known-Only Capability Display Categories (`src/components/OperationReviewDialog.svelte`)**:
  - Replaced prefix-based fallback classifiers with strict positive whitelisting of known native capability identifiers:
    - `file_read`: `file:read`
    - `sftp_mutation`: `sftp:create_file`, `sftp:create_dir`, `sftp:rename`, `sftp:delete`, `sftp:write_text`, `sftp:upload`
    - `remote_command`: `service:inspect`, `service:control`, `process:terminate`, `docker:restart`, `shell:execute`
  - Any unknown capability identifier (including reserved-prefix identifiers like `sftp:future_read` or `service:future_capability`) receives neutral copy ("受控操作警告", "向底层环境请求执行该项受控能力") without invented transport claims or execution effects.
  - Approval handlers, cryptographic digest bindings, risk ratings, and callbacks remain completely frozen.
  - Added focused edge regressions in `operationReviewDialog.test.ts`.

- **CF-C3: Single-Owner Awaited Disposal with Error Propagation**:
  - Removed error swallowing (`catch {}`) from `afterEach` in `connectionFeedbackPresentation.test.ts`, `operationReviewDialog.test.ts`, `terminalLifecycleFeedback.test.ts`, and `hostManagement.test.ts`.
  - Migrated instance tracking to `Set<Record<string, unknown>>` with `safeMount` and `safeUnmount`, preventing double-unmounting by deleting instances from the tracking set prior to explicit unmount.
  - Tracked the legacy `sftp:upload` test in `operationReviewDialog.test.ts` and provided single-owner awaited disposal for terminal lifecycle cases (c) and (d) in `terminalLifecycleFeedback.test.ts`.
  - Guaranteed restoration of DOM, mocks (`vi.restoreAllMocks()`), and window property descriptors in `finally`/finalization blocks even upon disposal failure, then aggregated and re-threw cleanup errors.

- **CF-C4: Evidence Safety, Preflight Reporting & Guarded Build Output Cleanup (`.agy-orchestration/connection-feedback-ux-20261028-03.runner.ps1`)**:
  - Implemented exclusive file creation (`[System.IO.FileMode]::CreateNew`) for all gate logs, verification log, and receipt JSON, emitting a clear refusal to stderr and non-zero exit on any evidence collision without overwriting or truncating existing files.
  - Covered preflight checks (verifying sole delete root is initially absent and disk headroom >= 1 GiB) under comprehensive failure reporting.
  - Flushed all raw gate logs and live verification log events to disk prior to artifact deletion.
  - Maintained fail-closed ancestor inspection through the drive root and BFS link-before-enqueue child inspection.
  - Verified exact owned process identity and termination, followed by literal bottom-up deletion of scoped build output `D:\irain\shell_axon\.agy-worker-state\connection-feedback-ux-20261028-03.frontend-dist` (819463 bytes, 8 files, 2 directories removed) and verified post-deletion absence.

- **CF-C5: Final Verification Counts & Real Evidence**:
  - Full Frontend Suite: 655 passed tests across 33 test files (`npm.cmd test -- --run --reporter=verbose`).
  - Five affected suites (133 tests passed): `connectionFeedbackPresentation.test.ts` (20 tests), `operationReviewDialog.test.ts` (19 tests), `terminalLifecycleFeedback.test.ts` (61 tests), `hostManagement.test.ts` (19 tests), `recentHostHistory.test.ts` (14 tests).
  - Svelte/TypeScript static check (`npm.cmd run check`): 0 errors, 0 warnings.
  - Scoped production build (`npm.cmd run build -- --outDir .agy-worker-state/connection-feedback-ux-20261028-03.frontend-dist`): exit code 0, generated `index.html`, and cleaned per AGENTS.md rules.
  - Packaged binaries, target backups (`_t11_bak`), dependencies, git, and all historical evidence preserved; verification bounded to JSDOM/mock frontend environment.

### Validation Closeout Pass (connection-feedback-validation-closeout-20261028-04) — 2026-10-28

- **CF-V1: Single-Owner Awaited Disposal on New Terminal Lifecycle Callsites (`src/__tests__/terminalLifecycleFeedback.test.ts`)**:
  - Wired the two exact `channel_stream_ended` test callsites into the existing `safeMount`/`safeUnmount` Set ownership and awaited `afterEach`:
    1. `"displays understandable Chinese message and bounded technical detail for channel_stream_ended"` (mounts `TerminalConnectionHarness`).
    2. `"displays understandable tab badge and subbar for channel_stream_ended without raw code as primary text"` (mounts `HostTabBarHarness`).
  - Guarantees instance disposal even upon assertion failure while preventing double-unmounting or cleanup error swallowing.
  - Legacy tests remain untouched; only the two newly-added terminal callsites were updated.

- **CF-V2: Dominating Ownership Gate & Cleanup Dispatch in Reference Runner (`.agy-orchestration/connection-feedback-validation-closeout-20261028-04.runner.ps1`)**:
  - Added explicit ownership gate `Test-BuildCleanupEligibility` wired directly into `Invoke-GuardedCleanupDispatch` dominating the production `finally` cleanup entrypoint.
  - Requires positive verified initial absence/preflight AND genuinely started/tracked owned build before any traversal or deletion.
  - Pre-existing output, failed/missing preflight, check/test failure before build, failed spawn, or live/unknown process status triggers immediate skip with zero traversal/deletion, clear skipped reason, and truthful non-PASS result.
  - Owned partial build failures remain eligible for cleanup after exact processes cleanly stop, keeping the original gate failure as non-PASS.
  - Verified via memory-only PowerShell regression (`.agy-orchestration/connection-feedback-validation-closeout-20261028-04.ownership-regression.ps1`): AST domination check passed; all 6 cases passed (pre-existing root, headroom failure, no build/failed spawn, live/unknown work, valid completed owned build, owned partial failed build) reaching only an injected no-op observer and zero real File/Delete methods.

- **CF-V3: Focused Closeout Verification & Frozen Historical Gates**:
  - Fresh Focused Vitest Suite: 61 passed tests across 1 file (`npm.cmd test -- src/__tests__/terminalLifecycleFeedback.test.ts --reporter=verbose`).
  - Fresh Ownership Regression: 6 memory-only cases passed + AST domination check passed.
  - Zero real build or deletion activity executed in this 04 closeout; reference output `connection-feedback-validation-closeout-20261028-04.frontend-dist` remains absent.
  - Full frontend suite (655 tests / 33 files), typecheck (0 errors / 0 warnings), scoped build, and Codex independent checks (133 tests / 5 files) from 03 remain HISTORICAL with all production frontend and native code frozen.

### Ownership Guard Closeout Pass (connection-feedback-ownership-guard-closeout-20261028-05) — 2026-10-28

- **CF-V2-INVENTORY: Process Inventory Refusal & Tracked Build Membership Guard (`.agy-orchestration/connection-feedback-validation-closeout-20261028-04.runner.ps1`)**:
  - Preserved original 04 reference runner bytes to same-job source backup (`.agy-worker-state/connection-feedback-ownership-guard-closeout-20261028-05.source-backup.connection-feedback-validation-closeout-20261028-04.runner.ps1`, SHA-256 `5F5F12027EF633D5AE8130FC8647484EB3C127C70B31882A1CEC8135D02EE888`) before minimal guard-only amendment.
  - Closed fail-open boundary in `Test-BuildCleanupEligibility`: missing or empty process inventory is refused before eligibility (`Eligible = false`), and the genuinely tracked build process record is positively required to belong to the owned process inventory before cleanup eligibility.
  - Kept all existing preflight, genuine-start tracking, finished-process checks, actual finally guard->dispatch wiring, path/BFS link checks, evidence protection, and failure behavior.
  - Verified via process-free memory-only PowerShell regression (`.agy-orchestration/connection-feedback-ownership-guard-closeout-20261028-05.ownership-regression.ps1`):
    - AST function projection executes only `Test-BuildCleanupEligibility` and `Invoke-GuardedCleanupDispatch` definitions without running or dot-sourcing the main runner pipeline.
    - Evaluated 11 pure memory cases with in-memory process doubles and no-op observer (zero child processes, sleeps, network, fixtures, builds, or File/Delete calls):
      1. Missing preflight / ownership -> refused, 0 observer calls (`PASS`).
      2. Pre-existing output -> refused, 0 observer calls (`PASS`).
      3. Headroom / preflight failure -> refused, 0 observer calls (`PASS`).
      4. No build / failed spawn -> refused, 0 observer calls (`PASS`).
      5. Live owned work (WaitTimeoutMs 0, process double) -> refused, 0 observer calls (`PASS`).
      6. Unknown owned status (WaitTimeoutMs 0, process double) -> refused, 0 observer calls (`PASS`).
      7. Valid completed owned build -> eligible, exactly 1 no-op observer call (`PASS`).
      8. Partial failed owned build -> eligible, exactly 1 no-op observer call, non-PASS outcome preserved (`PASS`).
      9. Missing process inventory (`OwnedProcesses = $null`) -> refused, 0 observer calls (`PASS`).
      10. Empty process inventory (`OwnedProcesses = @()`) -> refused, 0 observer calls (`PASS`).
      11. Inventory lacking tracked build (`OwnedProcesses = @($other)`) -> refused, 0 observer calls (`PASS`).
  - Prior evidence (61 terminal tests from 04, 655/33 full suite and 133/5 independent checks from 03) accepted and frozen; general reusable cleanup approval is not asserted.

### Terminal Preferences Live Synchronization Pass (terminal-preferences-live-sync-20261028-01) — 2026-10-28

- **Scope & Delivery**:
  - Implemented the functional gap where saved terminal display preferences (`terminalFontSize` and `terminalScrollbackLines` from `AppSettings`) were not loaded on startup or propagated to existing/new terminal adapters.
  - Startup restoration: `loadTerminalPreferences()` in `App.svelte` loads validated preferences independently of host/layout/session initialization without blocking user interaction or sessions. Displays truthful error banner on read failure with actionable retry.
  - Stale read rejection: Monotonic revision tracking (`terminalPreferencesAckRevision`) guarantees that a delayed startup or retry read never overwrites a newer acknowledged save.
  - Acknowledged persistence wiring: `SettingsModal.svelte` propagates only backend-acknowledged `saveAppSettings` results via typed callback `onSettingsSaved`, guarding against duplicate concurrent saves with in-flight state and button disabling, while preserving real backend error provenance.
  - In-place adapter option update: `ITerminalAdapter.updateOptions` and `getOptions` implemented across `MockTerminalAdapter` and `XtermAdapter`. Adapters update font size and scrollback in place without recreation, disposal, output loss, or reconnection. Visible terminals refit immediately upon font changes; hidden session tabs fit normally on reveal.
  - Asynchronous initialization resilience: Adapters initializing asynchronously receive the latest acknowledged options upon `Terminal` instance creation.
  - Bounded validation & defaults: Integer font size strictly bounded to [10, 32] (default 13); scrollback strictly bounded to [100, 50000] (default 1000). Non-finite or out-of-bounds inputs fall back safely without unbounded memory allocation.
  - Demo simulation view: Inline font size styling honors display preferences while keeping backend buffer limits intact.
  - Quality verification: Added `src/__tests__/terminalPreferences.test.ts` (14 focused tests in pass 01) covering bounded validation, mock and xterm in-place option updates, pre-init option delivery, multi-tab propagation, save duplicate guards, error provenance, startup failure retry, stale read rejection, and zero shell/AI side effects.
  - Full suite verification: `npm.cmd run check` passed with 0 errors and 0 warnings; `npm.cmd test -- --reporter=verbose` passed with 669 tests across 34 test files.
  - Frontend-only validation note: This pass verifies frontend source logic and regressions only; native Rust implementation, package builds, Cargo targets, and installers remain frozen and are not re-packaged or claimed as a new release acceptance.

### Terminal Preferences Live Synchronization First Repair (terminal-preferences-live-sync-20261028-02) — 2026-10-28

- **Scope & Delivery**:
  - Point 1 (Settings Save & Modal Draft Ownership): Separated physical save ownership (`isSavingPreferences`, `activeSaveTransactionId`) from read and view revisions in `SettingsModal.svelte`. Synchronous acquisition with snapshot dispatch; physical lock is strictly released upon exact transaction settlement regardless of modal close/reopen view revisions. Real native acknowledgements update living `App` state and preserve `onAiConfigMutated` (`settings_saved`) notifications even after close/reopen. Preserved newer unsaved modal form drafts typed during pending save requests (Scenario B) rather than overwriting with older acknowledgements, while updating unedited fields. Guarded against stale reads from `loadAllData()` overwriting in-flight save drafts or newer accepted settings (Scenario A). Disposed UI and callbacks remain uninvoked.
  - Point 2 (Workspace Preference Read Settlement & Retry): In `App.svelte`, separated read ownership and pending promise coalescing from save acknowledgement revisions (`lastAcknowledgedSaveRev`). Older pending reads never roll back newer acknowledged saves and cannot strand `isLoadingTerminalPreferences`. Duplicate concurrent retries are physically coalesced to the active read promise, and compact truthful loading state ("重试中…") is displayed with button disabled state.
  - Point 3 (Meaningful Regressions & Resource Ownership): In `src/__tests__/terminalPreferences.test.ts` (expanded to 17 tests), added controlled local `@xterm/xterm` and `@xterm/addon-fit` module doubles verifying successful initialization (`hasInitFailed` false), strictly one constructed terminal double, actual `terminal.options.fontSize` and `terminal.options.scrollback` after init and live update, pre-init write flushing, and retained buffer without recreation or disposal. Added deferred boundary proof showing live options updated during pending init reach terminal construction. Integrated real mounted `App` -> `SettingsModal` -> `TerminalPanel` assertions verifying options reach actual rendered terminal DOM elements (`.xterm-mock-screen` or `.pane-body.terminal-view`), deterministic Scenario A (close/reopen pending save), Scenario B (newer draft edit during pending save), failed read retry coalescing, and comprehensive side-effect spies covering `sendTerminalInput`, `connectSession`, `testAiProvider`, `sendAiChatMessage`, and `previewAiContext`. Enforced strict single-owner disposal of all mounted components and adapters with alert descriptor restoration in `afterEach` finally blocks.
  - Point 4 (Authoritative 02 Runner): Created small fresh `.agy-orchestration/terminal-preferences-live-sync-20261028-02.runner.ps1` running authorized `npm.cmd run check` and `npm.cmd test -- --reporter=verbose`, writing CreateNew raw evidence and verification receipt under `.agy-worker-state/`, requiring positive actual test/file counts (> 0), and propagating any command or receipt failure as non-zero exit code. Frozen 01 runner and old logs remain untouched.
  - Evidence distinction: Frontend checks and tests verified passing; native Rust binaries, installers, and historical evidence remain frozen and are not re-packaged or claimed as new binary delivery.

### Terminal Preferences Closeout Recovery (terminal-preferences-closeout-recovery-20261029-04) — 2026-10-29

- **Scope & Delivery**:
  - Point 1 (Diagnosis & Resolution of Test Suite Stall): Identified the focused suite freeze as an infinite reactive cycle in `SettingsModal.svelte`. Synchronous state access (`appSettings`) within `$effect(() => { if (isOpen) loadAllData(); })` caused Svelte 5 to register `appSettings` as a reactive dependency of the effect, which re-triggered infinitely upon read completion. Resolved by wrapping `loadAllData()` in Svelte 5 `untrack()`.
  - Point 2 (DOM Input Intent & Editability Restoration): Removed `disabled={isSavingPreferences}` from preference inputs in `SettingsModal.svelte` to restore genuine input editability during in-flight saves while keeping save single-flight on the save control. Added `use:trackPreferenceInput` action to ensure direct DOM input/change event handling registers edit intent without depending on event bubbling delegation.
  - Point 3 (Monotonic Edit Intent & Read Arbitration): Removed `preferenceIntentRevs.* = 0` resets on save acknowledgement, enforcing monotonic revision counters that preserve changed-and-changed-back edits against stale reads while allowing untouched fields (scrollback) to hydrate cleanly.
  - Point 4 (Scenario C Regression & Cleanup Propagation): Repaired Scenario C test fixture in `src/__tests__/terminalPreferences.test.ts` to defer specifically the reopened read rather than using a fragile global call count ordinal. Propagated errors in `afterEach` cleanupDeferreds while ensuring complete unmount and mock restoration.
  - Point 5 (Authoritative Verification Runner): Created `.agy-orchestration/terminal-preferences-closeout-recovery-20261029-04.runner.ps1` and completed Gate 1 (19/19 focused tests), Gate 2 (`npm.cmd run check` with 0 errors/0 warnings), and Gate 3 (full suite: 34 files, 674 tests passed). All raw evidence and receipt exclusively written under `.agy-worker-state/`.
  - Preservation note: All Rust sources, native binaries, installers, historical test logs, and backups remain frozen and intact.

### Local Data Status UI Wiring & Verification (local-data-status-ui-20261029-01) — 2026-10-29

- **Scope & Delivery**:
  - Point 1 (Strong Types & IPC Client Validation): Added `LocalDataFile` and `LocalDataInventory` in `src/types/workspace.ts`. Implemented `validateLocalDataInventory(raw)` and `getLocalDataInventory()` in `src/services/tauriClient.ts` invoking native `get_local_data_inventory`. Validated response fields strictly: non-empty string directory, typed file list, integer byte sizes, boolean exists status, and array of host IDs. Browser preview mode explicitly rejects with unavailable wording and never fabricates mock disk data or directories.
  - Point 2 (Isolated UI Component in Audit Branch): Created `src/components/LocalDataStatusPanel.svelte` mounted exclusively inside the audit branch of `SettingsModal.svelte`. Default collapsed; lazy first read on explicit expansion without triggering IPC calls on modal open or unrelated tab switches. Displays authoritative returned storage directory as selectable text, files as compact table with filename, description, status (`已存在` vs `未生成`), and byte size. Honest runtime profile tag describes isolated-trial, pending, unverified, or standard mode without issuing extra profile IPC calls.
  - Point 3 (Single-Flight Guard, Error Recovery & Stale-Refresh Semantics): Synchronous single-flight guard in component handler and disabled toggle/refresh DOM buttons while unresolved prevent duplicate reads. Initial read failure provides actionable retry. Refresh failure preserves existing snapshot with explicit stale indicator and warning banner without clearing data or falsely showing success. Unmount/ownership guards discard out-of-order or late results upon tab departure or modal close.
  - Point 4 (Truthful Presentation & Native Contract Boundaries): Strictly limited to the 6 backend-enumerated configuration files (`hosts.json`, `host_groups.json`, `known_hosts.json`, `settings.json`, `conversations_v2.json`, `workspace_layout.json`). Does not represent a full disk or audit inventory. Native `hostsWithCredentials` collects host IDs and is not presented as credential proof. Exists with size 0 is rendered as real zero-byte file; absent file is marked as '未生成' (not healthy empty). No open-folder, deletion, cleanup, clipboard, or filesystem mutation actions.
  - Point 5 (Focused Suite & Regression Coverage): Added `src/__tests__/localDataStatus.test.ts` (13 tests) covering browser unavailable rejection, payload schema validation, no-read while collapsed or across tabs, mapped native results, zero vs absent files, single-flight guard and busy DOM, error recovery on retry, stale-refresh presentation, tab departure and unmount with in-flight request, and isolated trial vs production paths.
  - Point 6 (Authoritative Verification Runner): Created `.agy-orchestration/local-data-status-ui-20261029-01.runner.ps1` with exclusive `CreateNew` log/receipt handling, zero file deletions, and verified all 3 gates: Gate 1 focused vitest (13/13 passed), Gate 2 typecheck (`npm.cmd run check`, 0 errors/0 warnings), and Gate 3 full Vitest suite (35 files, 687 passed). All native Rust code, binaries, and historical evidence preserved intact.

### Local Data Status UI Focused Repair (local-data-status-ui-20261029-02) — 2026-10-29

- **Scope & Delivery**:
  - Point 1 (LD01: Disclosure Lifecycle, Independent Collapse & Simplified User Copy): Removed disclosure toggle disabling at `isLoading`. Allowed collapsing while a read is pending and reopening while that same read is in flight without dispatching extra IPC requests or releasing the read lock. Read responses settle naturally and are cached on the living instance without auto polling or mutations. Simplified copy to ordinary user terms ('本地数据状态') and concise explanation ('展示应用核心配置文件及存储目录（不包含日志、缓存或全盘文件）'), removing developer-centric '后端预置声明' and reliability/security disclaimers from the product UI. Retained six-file and credential-proof limits in technical documentation.
  - Point 2 (LD02: Overlap Regression Tests & Settings Navigation): Strengthened `src/__tests__/localDataStatus.test.ts` (expanded to 19 tests) and added `src/__tests__/fixtures/LocalDataStatusSettingsHarness.svelte`. Covered real tab switching and modal close/reopen where an old in-flight success or rejection settles after a replacement panel has begun its fresh read or displayed fresh data, verifying that the replacement panel retains clean ownership of its loading, error, and result states. Removed all optional clicks, asserting exact DOM presence and `aria-selected` / `aria-expanded` attributes. Added coverage for malformed backend responses and visible error recovery.
  - Point 3 (LD03: IPC Trust-Boundary Unknown Narrowing & Path Text Preservation): Updated `validateLocalDataInventory(raw: unknown)` and `invoke<unknown>` in `src/services/tauriClient.ts` to consume `unknown` without `any`, using explicit type guards and narrowing. Preserved returned authoritative directory and filename text verbatim without trimming, only trimming for non-empty string validation. Ensured invalid shapes throw explicit honest errors rather than synthesizing fake empty/zero defaults.
  - Point 4 (Verification & Zero-Deletion Gate): Executed authoritative verification runner `.agy-orchestration/local-data-status-ui-20261029-02.runner.ps1` with exclusive `FileMode::CreateNew` writes. All 3 gates passed: Gate 1 focused vitest (19/19 passed), Gate 2 typecheck (`npm.cmd run check`, 0 errors/0 warnings), and Gate 3 full Vitest suite (35 files, 693 passed). Distinguishes source-only verification from the unchanged delivered executable at `output/trial-20261027-01/shellaxon.exe`. Zero bytes deleted, no build/cargo run, all historical 01 and baseline evidence preserved.

### Remote Log Auto-Refresh Recovery & Validation (remote-log-auto-refresh-recovery-20261029-02) — 2026-10-29

- **Scope & Delivery**:
  - AR01 (Visibility & Physical Settlement Coordination in `src/components/RemoteLogPanel.svelte`): Fixed the scheduler coordination bug in `handleVisibilityChange`. When the document transitions to visible while an in-flight physical read is still pending, the visible branch clears `isSuspendedByVisibility` but does not prematurely increment `autoRefreshEpoch` or schedule a 5-second timer. Instead, it waits for the in-flight read's actual physical settlement in its `finally` block, which then schedules exactly one new tick after 5000ms. If the document is hidden while a read is pending, settlement updates state and records suspension without scheduling. When visible again without pending reads, a single tick is scheduled 5000ms later. User pause, path edits, view collapse, and host/session/generation transitions increment epochs and invalidate all pending timers and late completions without resurrecting schedules.
  - AR02 (Confirmed Canonical Path Semantics in `src/services/remoteLogAutoRefresh.ts`): Updated `matchesAutoRefreshOrigin` and `isAutoRefreshEligible` to reuse the existing manual canonicalization semantics (`canonicalizeRemotePath(path.trim())`). Valid user inputs containing repeated slashes or dot segments (such as `/var//log/./syslog` and trimmed input) correctly match the confirmed canonical path (`/var/log/syslog`) and do not silently switch auto-refresh off on the first tick. Any actual path edit in the input box immediately stops auto mode, invalidates timers, and disables the auto-refresh control until a successful manual load occurs. No user input or native backend code was rewritten.
  - AR03 (Meaningful Lifecycle Regressions & Robust Local Teardown in `src/__tests__/remoteLogAutoRefresh.test.ts`): Expanded the test suite from 13 to 18 tests. Preserved all existing 13 test assertions and added 5 new mounted IPC fake-clock tests:
    - Test 14: Canonical path handling with raw input (`  /var//log/./syslog  `), verifying first manual load and subsequent auto tick payload (`/var/log/syslog`), preservation of input DOM value, continuous auto mode, and immediate cancellation upon path edit.
    - Test 15: Visible transition while an auto read is pending, proving zero parallel/duplicate dispatches beyond 5s, exact settlement, and exactly one next read 5000ms after settlement; plus late resolution after user pause never restarting auto mode.
    - Test 16: Generation-only transition (generation 3 -> 4) and mismatched `session.hostId !== activeHost.id` while enabled, proving immediate cancellation and button disabled state.
    - Test 17: Context change (session disconnect) while document is hidden, proving visibility resume is completely defeated.
    - Test 18: Actual unmount of instance 1 with pending read, followed by remount of instance 2 on the same origin, proving instance 2 defaults to OFF (manual mode), ignores late settlement from instance 1, and only activates upon its own manual load and opt-in.
    - Teardown: Faithfully captures and restores exact `window.__TAURI_INTERNALS__` and `document.visibilityState`/`hidden` property descriptors and absence, settles/consumes all owned deferred IPC with error aggregation, awaits unmount of tracked components, restores fake timers/mocks, and removes only this suite's owned target element without swallowing errors.
  - AR04 (Authoritative Verification Runner & Documentation): Created `.agy-orchestration/remote-log-auto-refresh-recovery-20261029-02.runner.ps1` with exclusive `FileMode::CreateNew` handling, zero file deletions, and verified all 4 gates: Gate 1 focused vitest (18/18 passed), Gate 2 typecheck (`npm.cmd run check`, 0 errors/0 warnings), Gate 3 compatibility suite (`remoteLogViewer.test.ts` and `remoteLogAiContext.test.ts`, 61/61 passed), and Gate 4 full Vitest suite (36 files, 711 passed). Distinguishes source-only verification from the unchanged delivered executable at `output/trial-20261027-01/shellaxon.exe`. Periodic bounded snapshots remain read-only polls; continuous streaming/tail -f remains deferred. All historical 01 and baseline evidence preserved intact.

### Remote Log Auto-Refresh Test Closeout (remote-log-auto-refresh-test-closeout-20261029-03) — 2026-10-29

- **Scope & Delivery**:
  - TC01 (Test Isolation & Property Capture Guard Repair in `src/__tests__/remoteLogAutoRefresh.test.ts`): Resolved the defect where `beforeEach` capture of `window.__TAURI_INTERNALS__` caused `capturedPropertyRecords.length` to be nonzero, silently bypassing `setDocumentVisibility`'s initial capture of `document.visibilityState` and `document.hidden`. Replaced the list-length check with an idempotent per-property guard (`capturedPropertyRecords.some((record) => record.target === tgt && record.property === prop)`) in `capturePropertyDescriptor`. Ensured consistent pre-mutation capture of `window.__TAURI_INTERNALS__`, `document.visibilityState`, and `document.hidden` in `beforeEach`, while guaranteeing that repeated `setDocumentVisibility` calls never overwrite the saved baseline descriptor with mutated getters. Teardown safely restores original own descriptors or removes defined own properties via `delete` to restore prototype inheritance, propagating any errors through `AggregateError`.
  - TC02 (Direct Test Isolation Regression in `src/__tests__/remoteLogAutoRefresh.test.ts`): Added Test 19 directly exercising the capture, repeated hidden/visible mutation, and restoration flow: verifies initial baseline with `window.__TAURI_INTERNALS__` already captured, performs multiple `setDocumentVisibility('hidden')` and `setDocumentVisibility('visible')` transitions, verifies single-capture idempotency, invokes `restoreAllCapturedProperties()`, and asserts exact original descriptors, prototype fallback, and property absence for all affected targets (`visibilityState`, `hidden`, and `__TAURI_INTERNALS__`).
  - TC03 (Authoritative Verification Runner & Gates): Created `.agy-orchestration/remote-log-auto-refresh-test-closeout-20261029-03.runner.ps1` with exclusive `FileMode::CreateNew` handling and zero file deletions. Verified all 3 gates: Gate 1 focused vitest (19/19 passed, 1 file), Gate 2 typecheck (`npm.cmd run check`, 0 errors/0 warnings), and Gate 3 full Vitest suite (36 files, 712 passed). All production components (`RemoteLogPanel.svelte`, `remoteLogAutoRefresh.ts`), Rust native backend code, and the delivered binary at `output/trial-20261027-01/shellaxon.exe` remain frozen and unchanged.

### Windows OpenSSH Agent Native Implementation & Repair (ssh-agent-auth-implementation-repair-20261102-02) — 2026-11-02

- **Scope & Delivery**:
  - Point 1 (Native Policy & Trial Gate Isolation): Enforced strict rejection of `AuthMethod::Agent` in `connect_session_impl` (`src-tauri/src/api.rs`) when `RuntimeProfile::is_isolated_trial` is active, failing fast before any pipe contact or signing attempt. In-memory `SecretStore` isolation does not encompass external host processes, so Agent access is denied natively in isolated trials. Frontend Agent UI remains disabled until native acceptance. Non-Windows platforms return `UnsupportedAuthMethod`.
  - Point 2 (Windows OpenSSH Agent Protocol & Lifetime-Safe Signer): Implemented `src-tauri/src/session/agent.rs` with `AgentSigner` implementing `russh::Signer` with a `'static + Send` future by wrapping an `Arc<tokio::sync::Mutex<DynAgentClient>>` and cloning `AgentIdentity`. Provides session generation tracking, deadline enforcement, and cancellation checks directly within signer invocations.
  - Point 3 (Key Enumeration, Single Overall Deadline & Barrier Cancellation): Implemented `prepare_agent_keys` querying the Windows named pipe `\\.\pipe\openssh-ssh-agent`. Differentiates ordinary public keys from certificates; cert-only returns descriptive honest errors without masquerading. Limits authentication candidate attempts (`MAX_AGENT_IDENTITIES_ATTEMPT = 10`), handles busy pipe retries with cancellation checks, and enforces a single Agent-phase deadline across connect, identities query, RSA negotiation, key attempts, and signing. Cancellation and generation invalidation observed during awaits and immediately before `sign_request`, producing zero new requests on invalidation and discarding late replies.
  - Point 4 (Transport Integration & Verification Precedence): Updated `SshTransportHandler::connect` in `src-tauri/src/session/transport.rs`. Preserves TOFU/known-hosts verification *before* any Agent pipe contact or signing. In the authentication step, negotiates RSA hash algorithms strictly for SHA-2 (SHA-512 emits flag 4, SHA-256 emits flag 2, absent extension probes SHA-256 with flag 2; legacy-only ssh-rsa and negotiation errors explicitly refuse flag 0 and skip unsupported RSA keys).
  - Point 5 (Offline Unit & Regression Test Suite with Owned Fixtures): Added comprehensive in-memory duplex fake agent tests covering normal authentication, zero identities, cert-only identities, sign refusal, malformed frames, oversized frames, timeout/hang, cancellation, and mid-flight invalidation. All mock SSH servers (`OwnedMockSshServer`) and fake agent handles (`FakeAgentHandle`) provide explicit `stop().await` joining all worker tasks on both success and failure paths. Added API tests verifying trial rejection before I/O versus normal runtime gate admission using ephemeral owned fixtures, and added an end-to-end `AuthMethod::KeyFile` positive lifecycle regression.
  - Point 6 (Exclusive Verification & Guarded Cleanup): Created `.agy-orchestration/ssh-agent-auth-implementation-repair-20261102-02.verify.ps1` enforcing `--locked --offline` cargo checks, dedicated target and fixture directories, full child process and active process use verification, drive-root ancestor reparse checks, and bottom-up literal-path cleanup preserving all application, source, backup, and historical artifacts.

### Windows OpenSSH Agent Validation Closeout & Process Guard Hardening (ssh-agent-auth-validation-closeout-20261102-03) — 2026-11-02

- **Scope & Delivery**:
  - Finding C1 (Exact Test Synchronization, Platform Attributes & Negotiation Error Branch): Replaced sleep-based delays in transport mid-enumeration, pre-sign invalidation, and delayed-sign tests with explicit reached-stage acknowledgment channels and release triggers. Proved zero new sign requests on pre-sign generation invalidation and verified late responses are discarded without publishing stale handles. Fixed `DelayedIdentities` to answer the consumed initial request on release and verified normal resume. Replaced blocking thread sleep in budget exhaustion tests with cooperative async delay. Added owned-mock real RSA negotiation-error branch validation. Reused an embedded synthetic public RSA fixture with OnceLock caching, reducing RSA test generation time by >99%. Gated Windows Agent-positive test cases with `#[cfg(windows)]` and added `#[cfg(not(windows))]` platform rejection test coverage.
  - Finding C2 (Guaranteed Owned Lifecycle & Failure Teardown): Eliminated the detached secondary worker registration spawn in `FakeSshAgent::spawn_connector`, registering worker handles synchronously and immediately before connector future completion. Built a scoped scenario test runner ensuring fake Agent and mock SSH server stop and worker join completion are executed even when scenario assertions fail. Proved complete worker termination on both success and induced panic failure.
  - Finding C3 (Process Guard Hardening & Pure-Memory Regressions): Hardened the process safety inspection guard in the dedicated runner (`Assert-ProcessSafetyAndNoActiveUse`) to reject active compilers (`cargo.exe`, `rustc.exe`, `link.exe`, `cl.exe`) with unavailable or empty command lines, and reject any process running from or targeting cleanup directories even when `ExecutablePath` is unavailable. Added direct in-memory regression tests covering all reproduction cases, active child process checks, and empty/failed inspection handling before heavy validation. Enforced bottom-up literal path deletion preserving all source, backups, node modules, and historical artifacts.
  - Source & Frontend Freeze: All production authentication logic, trial isolation policies, transport handling, and frontend UI remain strictly byte-frozen; frontend Agent UI remains disabled until full native deployment.

### Windows OpenSSH Agent Test Wiring & Lifecycle Closeout (ssh-agent-auth-test-wiring-closeout-20261103-04) — 2026-11-03

- **Scope & Delivery**:
  - Finding W1 (Real Scoped Lifecycle Wiring & Idempotent Stop): Wired the shared scoped test runner `run_scoped_agent_scenario` directly into all new fixture-backed Agent and KeyFile transport scenarios and the normal-runtime API test. Extended `run_scoped_agent_scenario` to handle synchronous scenario-construction panics as well as asynchronous assertion failures, guaranteeing that `FakeAgentHandle` and `OwnedMockSshServer` stop and worker join completion finish before propagating panics. Refactored `FakeAgentHandle::stop` and `OwnedMockSshServer::stop` with single-consumer join-once semantics and explicit completion state, ensuring sequential repeated stop and concurrent stop are safe, observable, and never re-poll consumed `JoinHandle` instances. Verified both induced panic failure teardown (proving worker completion, mock session termination, and socket release) and normal success path in the induced-failure regression, plus added dedicated sequential/concurrent repeated-stop tests.
  - Finding W2 (Actual Process Guard AST Regression & Exclusive Evidence): Implemented dedicated in-memory AST regression `.agy-orchestration/ssh-agent-auth-test-wiring-closeout-20261103-04.process-guard-regression.ps1` that parses the actual runner via PowerShell AST, extracts and binds the authoritative `Assert-ProcessSafetyAndNoActiveUse` and `Invoke-GuardedCleanup` functions without copied mirrors, and verifies all 6 safety refusal cases plus zero-deletion refusal control flow with fake records and deletion callbacks. Created dedicated runner `.agy-orchestration/ssh-agent-auth-test-wiring-closeout-20261103-04.verify.ps1` with mandatory Gate 0, AST-based wiring check, scoped rustfmt, verified production check reuse, offline locked transport and API tests, and bottom-up guarded cleanup with immutable `FileMode::CreateNew` evidence generation.
  - Strict Source & Frontend Freeze: All production authentication logic, trial gates, transport code, Cargo dependencies, and frontend UI remain strictly byte-frozen; all bytes prior to `#[cfg(test)]` in `agent.rs`, `transport.rs`, and `api.rs` remain 100% byte-identical.

### Windows OpenSSH Agent Interleaving & Cancellation Scope Closeout (ssh-agent-auth-final-interleaving-scope-20261103-05) – 2026-11-03

- **Scope & Delivery**:
  - Finding I1 (Individual Scoped Interleaving Scenarios): Replaced the combined `test_agent_timeout_cancel_and_stale_generation_protection` test block with six independent `#[tokio::test] #[cfg(windows)]` functions sharing the common prefix `test_agent_timeout_cancel_and_stale_generation_protection_<case>` (`precancel`, `enum_invalidation`, `presign_cancel`, `sign_invalidation`, `budget_exhaustion`, `hang_timeout`). Each scenario provisions its own in-memory secrets, trusted mock server, and fake Agent, and executes through the existing verified `run_scoped_agent_scenario` runner, guaranteeing fixture cleanup before assertion failure propagation.
  - Finding I2 (Byte-Frozen Seams & AST-Bound Guard Reuse): Byte boundaries before and after the test block in `transport.rs`, and entire files `agent.rs` and `api.rs`, remain strictly byte-identical. The focused verification runner binds authoritative process guard and cleanup ASTs directly from the verified baseline runner without drift or retyping, executing focused offline locked cargo tests for the six scenarios and performing bottom-up guarded cleanup.

### SSH Agent Auth UI Capability & Runtime Profile DTO (ssh-agent-auth-ui-capability-20261103-01) — 2026-11-03

- **Scope & Delivery**:
  - Point 1 (RuntimeProfileStatus DTO & Serialization Contract): Extended `RuntimeProfileStatus` with `sshAgentSupported: bool` using `#[serde(default)]` false in Rust for missing legacy compatibility. Normal Windows builds report `true` via `default_production()`, while isolated trial profiles and non-Windows report `false`. Added Rust unit tests verifying capability mapping and serde backward compatibility.
  - Point 2 (TypeScript Normalization & Boundary Validation): Updated `getRuntimeProfileStatus` in `src/services/tauriClient.ts` to normalize backend responses, accepting only literal `true` for `sshAgentSupported`, rejecting malformed required booleans (`isIsolatedTrial`, `memoryOnlyCredentials`), and defaulting missing, malformed, or browser fallback values to `false`.
  - Point 3 (App Capability Propagation & UI Gating): Updated `src/App.svelte` to forward `sshAgentSupported` from the active runtime profile into `ConnectionManager`. Gated real SSH Agent authentication behind verified runtime profile state: Agent is enabled only when profile status is loaded, without error, explicit capability true, not in isolated trial, and not using memory-only credentials. Pending, failed, or trial states keep Agent disabled and display honest unavailability tags.
  - Point 4 (Form Presentation & Zero Credential Draft Writes): Updated `ConnectionManager` to present a concise hint regarding pre-loaded local OpenSSH Agent keys, while suppressing OS Keyring protection badges and password/private-key inputs when Agent authentication is selected. On Agent submission, saves `authMethod: 'agent'`, omits hidden key-path drafts, never invokes `setHostCredentials`, and preserves existing saved host credentials.
  - Point 5 (Legacy Host Editability & Negative Submit Guard): Preserved legacy Agent host records in editable mode when capability is unavailable, displaying an informative explanation and enabling clean switching to supported password or key-file authentication. Verified meaningful negative submit prevention when Agent is unsupported.
  - Point 6 (Focused UI & Contract Regressions): Created `src/__tests__/sshAgentAuthenticationUi.test.ts` and `src/__tests__/fixtures/SshAgentConnectionHarness.svelte` covering IPC normalization, App capability forwarding, state-based denial, credential draft preservation, and legacy edit/submit guards with safe teardown. Updated `src/__tests__/isolatedTrialProfile.test.ts` and `src/__tests__/uiRedesignConnectionForm.test.ts`.
  - Point 7 (Dedicated Verification & Guarded Cleanup): Created `.agy-orchestration/ssh-agent-auth-ui-capability-20261103-01.verify.ps1` enforcing `npm run check`, parallel `npm test`, offline locked `cargo check`, targeted runtime-profile tests, AST-bound process guards, and guaranteed guarded cleanup in `finally` across dedicated `.agy-worker-state` targets and fixtures.

### SSH Agent Auth UI Capability & Guard Repair (ssh-agent-auth-ui-capability-repair-20261103-02) — 2026-11-03

- **Scope & Delivery**:
  - Finding A1 (Canonical Capability Fail-Closed Normalization): Corrected `getRuntimeProfileStatus` in `src/services/tauriClient.ts` to read exclusively from canonical `record.sshAgentSupported === true`. Removed the legacy snake_case `ssh_agent_supported` fallback; missing, null, string, numeric, or non-boolean canonical values fail closed to literal `false` even if an uncontracted snake_case alias is `true`. Validated required booleans (`isIsolatedTrial`, `memoryOnlyCredentials`), browser fallback (`false`), and native IPC error propagation.
  - Finding A2 (Preexisting Saved-Host Connect Invariant Restored): Removed the fabricated `hostToConnect` fallback in `ConnectionManager.svelte`. Restored the preexisting invariant: `onConnectHost` is invoked only when `onSaveHost` returns an actual saved `HostItem`. Connecting unsaved records or fabricating Linux/offline/zero-latency metadata when `onSaveHost` is absent or returns `void` is eliminated across both Agent and non-Agent auth flows. Preserved snapshot of `submittedAuthMethod` and zero secret-write policy.
  - Finding A3 (Accurate Unavailable State Reasons): Replaced inaccurate "未配置直通管道" (unconfigured-pipe) copy with concise, state-appropriate explanations shared between the form tip (`agent-unsupported-tip`) and submit rejection (`formError`): loading (`SSH Agent 状态正在检测中，暂不可用`), runtime read failure (`SSH Agent 运行时状态读取失败（<error>），暂不可用`), trial/memory-only (`独立试验会话与内存凭据模式下不支持使用 SSH Agent`), and unsupported build (`当前系统构建不支持 SSH Agent 认证`). Wording contains no service-readiness claims or pipe implementation details. Updated `src/__tests__/uiRedesignConnectionForm.test.ts` assertions accordingly.
  - Finding A4 (Narrow Runtime Profile Retry Callback): Exposed a narrow callback `onRetryRuntimeProfile` from `App.svelte` to `ConnectionManager.svelte` reusing existing `App.loadRuntimeProfile(forceRetry=false)` and its in-flight deduplication (`profileLoadInFlight`) without restarting workspace initialization. In the real SSH form, failed profile reads display a truthful error banner and retry button (`btn-retry-runtime-profile`) accessible even while Agent is disabled and default/alternative auth methods (`key_file`, `password`) are selected. Agent remains disabled during retry and enables only upon permitted status.
  - Finding A5 (Comprehensive UI & Handler Regression Coverage): Expanded `src/__tests__/sshAgentAuthenticationUi.test.ts` to cover:
    1. Canonical capability fail-closed behavior against missing/null/non-boolean canonical with snake_case `true`.
    2. Handler-level submit denial for legacy Agent under all negative states (pending, error, trial, memory-only, false, missing) proving 0 save calls, 0 connect calls, and 0 `setHostCredentials` calls, followed by recovery after transitioning to permitted state.
    3. Actual `App.svelte` deferred read failure, real SSH form retry button, in-flight read deduplication, and reactive enablement of Agent.
    4. Multi-credential draft isolation (password, key-path, private-key, passphrase, clear flags) with deferred `onSaveHost` and mode switching, proving zero credential writes and saved-object connect.
    5. Void/absent save callback prevention of fabricated connection for Agent and non-Agent, plus single connect for valid returned saved host.
    6. Legacy host editability and supported auth switching.
    Teardown is guaranteed with `safeMountHelper`/`safeUnmountHelper`, tracker cleanup, and settling deferred promises in `finally`.
  - Diagnostic & Verification Truthfulness: Full Vitest suite contains existing JSDOM canvas diagnostic (`Error: Not implemented: HTMLCanvasElement.prototype.getContext (without installing the canvas npm package)`); Rust workspace contains existing unused-code warnings. These diagnostics are existing baselines and not new failures. Parent documentation previously claimed `uiRedesignConnectionForm.test.ts` was updated although it was untouched in that round; that test is now truthfully updated with canonical reason assertions.
  - Verification & Non-Destructive Invariant: Verification executed via dedicated runner `.agy-orchestration/ssh-agent-auth-ui-capability-repair-20261103-02.verify.ps1` enforcing `npm run check` (0 errors, 0 warnings) and full parallel `npm test` (817 passed across 44 files). No Cargo rebuild, production build, disk fixture creation, or deletion was performed; all evidence is isolated to own state files.

### SSH Agent Auth UI Capability Test Closeout (ssh-agent-auth-ui-capability-test-closeout-20261103-03) — 2026-11-03

- **Scope & Delivery**:
  - Finding C1 (Real Credential-Clear Control Activation in UI - T1): Expanded `src/__tests__/sshAgentAuthenticationUi.test.ts` with dedicated regression test 7 preserving saved credential status (`hasPassword: true`, `hasPrivateKey: true`, `hasPassphrase: true`). The test directly clicks the actual DOM clear buttons (`清除密码`, `清除钥匙串私钥`, `清除短语`), asserts visible pending-clear badges (`将在保存时清除`) in both password and key_file tabs, switches to supported non-demo SSH Agent, and saves/submits. Verified that `onSaveHost` omits hidden `keyPath`, `setHostCredentials` receives 0 calls (including 0 clear writes), and `onConnectHost` is invoked exactly once with the returned saved `HostItem` without mutating component internals or using a real keyring.
  - Finding C2 (App Pending Profile Read Presentation & Guaranteed Cleanup - T2): Refactored test 3 in `src/__tests__/sshAgentAuthenticationUi.test.ts` to register both initial and retry deferred reads with `tracker.createDeferred<RuntimeProfileStatus>()`. Opens the actual `App.svelte` host creation modal while the initial profile read is pending, asserting pending credential pill presentation (`检测中...`), disabled Agent radio with unavailable pill text, and exactly one IPC read. Then rejects the initial profile, verifying error banner presentation, retry deduplication, and enablement upon retry fulfillment. Settle both deferred promises in `finally` with UI flush before guaranteed teardown.
  - Verification & Non-Destructive Invariant: Verification executed via dedicated runner `.agy-orchestration/ssh-agent-auth-ui-capability-test-closeout-20261103-03.verify.ps1` enforcing `npm run check` (0 errors, 0 warnings) and full parallel `npm test` (818 passed across 44 files). Preserved existing JSDOM canvas diagnostic disclosure and reused hash-identical native proofs without Cargo invocation or disk deletions.

### Dynamic SOCKS5 Forwarding Runtime & UI (dynamic-socks5-runtime-20261120-01) — 2026-11-20

- **Runtime wiring**: `PortForwardManager` now accepts `Dynamic` rules and runs a loopback-only SOCKS5 listener that negotiates each client through the staged `socks5.rs`/`socks5_io.rs` core, opens a real SSH `direct-tcpip` channel, sends success only after the channel exists, and relays bytes with the existing counters and idle watchdog.
- **Authority & lifecycle**: dynamic rules are host-only (no offline reservation), bind the authoritative session generation, stop on disconnect/reconnect/cancel, cap concurrent connections at 32, and share one 10-second absolute handshake/channel budget. `open_direct_tcpip_owned` plus a cleanup task closes SSH channels confirmed after a cancelled/timed-out client.
- **Persistence & UI**: saved definitions and runtime DTOs accept `local`/`dynamic`; dynamic requires an empty `remote_target` and a host owner. `SavedPortForwardPanel` adds a type selector, hides the fixed target for dynamic, disables reservation, and renders `Dynamic (D)` rows. No new IPC command was introduced.
- **Verification**: `cargo fmt --check` exit 0; `cargo clippy --all-targets --locked -- -D warnings` exit 0; `cargo test --locked` **799 lib passed, 8 ignored; e2e_docker 29 passed**, including a new in-process SSH end-to-end SOCKS5 test; frontend **58 files / 1010 tests passed** and `svelte-check` 0 errors/0 warnings.
- **Boundaries**: BIND, UDP ASSOCIATE, username/password and GSSAPI remain unsupported; remote (R) forwarding was not part of this pass; no packaged installer, real-server campaign, or Docker SFTP E2E was run. See `docs/SOCKS5_DYNAMIC_FORWARD_PROGRESS.md` §13.

### Remote (R) Port Forwarding Runtime & UI (remote-forward-runtime-20261120-01) — 2026-11-20

- **Threat design**: `docs/security/remote-forward-threat-design.md` fixes the remote listener to server `127.0.0.1`, the local target to `127.0.0.1`, host-only ownership, explicit user start, and no AI-proposable path.
- **Runtime**: `SshSessionHandle` requests/cancels `tcpip_forward`; the client handler admits `forwarded-tcpip` channels only for `127.0.0.1` and a live route; a route watcher removes admission immediately on stop and best-effort cancels the server listener. Start is published only after server acceptance, with pre/post active-session and generation revalidation.
- **Persistence & UI**: saved definitions/runtime DTOs accept `remote`; reservations are rejected; `SavedPortForwardPanel` adds the type, loopback warning, remote-port label, local-target field, and disables reservation. No new IPC command was introduced.
- **Verification**: `cargo fmt --check` exit 0; `cargo clippy --all-targets --locked -- -D warnings` exit 0; `cargo test --locked` **801 lib passed, 8 ignored; e2e_docker 29 passed**, including a real in-process `tcpip_forward` → `forwarded-tcpip` → local-target byte test; frontend **58 files / 1012 tests passed**, `svelte-check` 0 errors/0 warnings.
- **Boundaries**: no real OpenSSH campaign, no packaged installer, no wildcard bind/Unix-socket/port-0 remote forwarding, and no automatic re-establishment after reconnect. A malicious server that ignores the loopback bind remains a documented residual risk. See `docs/REMOTE_FORWARD_PROGRESS.md`.

### Serial Console Transport (serial-console-20261123-01) — 2026-11-23

- **Transport**: `session/serial.rs` opens one explicitly configured local device (8N1, no flow control) and runs a bounded reader/writer actor into the same terminal event and output-ring path as SSH PTY sessions.
- **Security**: device paths are allowlisted (`COM1..COM256`, `/dev/tty*`, `/dev/serial/*`), arbitrary files/raw devices are rejected before open, the isolated trial profile disables hardware access, and serial sessions have no SSH/SFTP/forwarding authority.
- **Model & UI**: `serial_baud_rate` is a defaulted host field; `ConnectionManager` offers Serial, swaps the port field for a baud selector, and hides jump/username/auth fields. Existing host records without the field load with 115200.
- **Lifecycle**: open failure creates an honest Error session; input is capped at 4096 bytes/queue 64; device read/write failure emits an Error terminal state and advances the generation; disconnect/reconnect drops the actor and port.
- **Verification**: `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings` exit 0; `cargo test --locked` **807 lib passed, 8 ignored; e2e_docker 29 passed**; frontend **58 files / 1013 tests passed**, `svelte-check` 0/0. New tests cover device allowlists, actor byte flow/failure, manager error session, and the Serial form payload. No physical serial hardware was available, so hardware acceptance remains pending. See `docs/SERIAL_TRANSPORT_PROGRESS.md`.

### TIL Local Terminal (til-local-terminal-20261123-01) — 2026-11-23

- **Transport**: `session/til.rs` opens a native PTY (ConPTY/openpty), spawns one allowlisted shell, and routes input, resize, output, and exit through the same terminal event/ring path as SSH PTY sessions.
- **Security**: shell selectors are allowlisted (`local`, PowerShell/pwsh/cmd on Windows; bash/zsh/sh on Unix), arbitrary executables/arguments are rejected, the isolated trial profile disables local shells, and TIL has no SSH/SFTP/forwarding authority.
- **Model & UI**: the TIL host's `host` field is the shell selector and `port` is 0; `ConnectionManager` offers TIL, shows a platform-appropriate shell selector, and hides network/credential fields.
- **Lifecycle**: open/spawn failure creates an honest Error session; closing kills the child and drops the PTY; a reader failure emits an Error state and advances the generation; a normal `exit` emits an Exit state with the child code.
- **Verification**: `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings` exit 0; `cargo test --locked` **811 lib passed, 8 ignored; e2e_docker 29 passed**; frontend **58 files / 1014 tests passed**, `svelte-check` 0/0. New tests cover shell allowlists/host validation, a real PTY roundtrip (computed output + exit), the manager invalid-shell Error session, and the TIL form payload. No packaged desktop acceptance was run. See `docs/TIL_LOCAL_TERMINAL_PROGRESS.md`.

### SSH Jump Chains (jump-chain-20261123-01) — 2026-11-23

- **Routing**: up to 8 SSH hops, nearest first. The farthest hop connects directly; each nearer hop and the target travel over the previous hop's `direct-tcpip` channel, with an independent SSH handshake and host-key check at every hop.
- **Safety**: `JumpLinkStore::set` rejects cycles at write time; `chain_ids_for` rejects cycles and over-deep chains at connection time; duplicate hop hosts are rejected; failures tear down every upstream session; disconnecting the target recursively disconnects all hops.
- **UI**: the jump-link editor no longer rejects multi-level chains; the help text describes the 8-hop limit and per-hop trust requirement. Existing single-hop behavior is preserved.
- **Verification**: jump-store chain/cycle/depth tests plus `test_multi_hop_chain_routes_and_tears_down`, which drives a target through two real in-process SSH jump fixtures, executes a command through the chain, and verifies cascading teardown. Full gates: **813 lib passed, 8 ignored; e2e_docker 29 passed**; frontend **58 files / 1014 tests**, `svelte-check` 0/0; `cargo fmt`/`clippy -D warnings` clean. See `docs/JUMP_CHAIN_PROGRESS.md`.

### Direct RDP Viewer (rdp-viewer-20261124-01) — 2026-11-24

- **Identity**: a custom `rustls` verifier pins the SHA-256 of the DER server certificate per `host:port` (`rdp_certificates.json`). First use aborts before credentials and returns the fingerprint for explicit confirmation; a changed certificate fails closed until the pin is removed in Settings.
- **Authentication**: direct TCP, mandatory NLA/CredSSP using the host password from the OS credential store. The client never negotiates legacy TLS or Standard RDP Security, and does not leak the username in the pre-TLS NEGO cookie.
- **Transport**: one desktop bounded to 800×600…1920×1200; IronRDP connection/session state runs on a dedicated single-threaded runtime (the state is not `Send`). Damage rectangles are coalesced into a 20-byte header + RGBA rows and pushed as raw bytes to `RdpViewer.svelte`; input is a generation-checked scan-code/mouse batch.
- **Boundaries**: no clipboard, audio, drive/printer/smart-card redirection, gateway, RDCleanPath, UDP transport, Kerberos, dynamic resize, multi-monitor, or RemoteApp. RDP sessions reject terminal text input/resize and are excluded from AI context.
- **UI**: RDP is offered in the host form with password auth, demo mode disabled, and no jump routing; Settings lists and un-pins RDP certificates through native confirmation.
- **Verification**: `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings` exit 0; `cargo test --locked` **830 lib passed, 8 ignored; e2e_docker 29 passed**; frontend **58 files / 1015 tests passed**, `svelte-check` 0/0. The in-process IronRDP fixture proves first-use fingerprint, changed-pin rejection, NLA, exact RGBA pixels, keyboard/mouse delivery, and disconnect. Real Windows RDP interoperability and packaged desktop acceptance remain pending. See `docs/RDP_PROGRESS.md` and `docs/security/rdp-threat-design.md`.

### Transport Reliability Fixes (transport-reliability-20261125-01) — 2026-11-25

- **RDP frames/input**: viewers can register before the native connect returns; the frontend keeps an RGBA snapshot and replays accumulated damage when a tab is reopened. Queued keys are dropped on desktop switch, and keys already dispatched receive their release event on the original session only; a rapid switch back to the same desktop suppresses stale releases. Closing a pending tab cancels the handshake by host token, ignores a late success, and uses cancel-aware response writes so a stuck network write cannot keep the session alive. TCP, TLS, CredSSP, and finalization share one 20 s deadline.
- **RDP certificates**: `trust`/`remove` write the candidate map first and swap memory only on success; a failed write reports an error and keeps the old record. Removal requires the fingerprint shown in the confirmation dialog.
- **Forwarding waits**: SOCKS5, local forwarding, remote forwarding, and jump/target channels are bounded. A remote start publishes a visible `starting` reservation and releases the operation gate before the SSH round trip, so other rules remain listable/stoppable; the panel can cancel that waiting start. If a forwarded request was polled but its result cannot be confirmed, the SSH transport is aborted and the caller is told to reconnect. SSH EOF now stops the session's forward listeners so idle ports are released.
- **Local transports**: the host form snapshots credentials by both protocol and auth method; Serial/TIL credential writes are rejected natively, and RDP accepts password credentials only.
- **Verification**: `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings` exit 0; `cargo test --locked` **834 lib passed, 8 ignored; e2e_docker 29 passed**; frontend **63 files / 1028 tests passed**, `svelte-check` 0/0. New tests cover stalled RDP negotiation timeout, certificate write failure rollback, pending RDP cancellation, SSH-EOF forward cleanup, remote start observability/stop while waiting, panel cancellation of a waiting start, protocol/auth-method-scoped credentials, frame delivery/replay, and input ownership across desktop switches. See `docs/TRANSPORT_RELIABILITY_20261125.md`.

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
