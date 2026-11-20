# SSH Idle Liveness Progress & Verification Status

## 1. Actual Scope
- Address silent 300-second SSH session termination without causing dead or unresponsive connections to persist indefinitely.
- Preserve existing public API of `TransportConfig`, connection/handshake/DNS deadlines, strict TOFU/hostkey verification, authentication methods and SSH Agent isolation, session generation counters, cancellation tokens, PTY lifecycle exit/EOF reporting, and SFTP subsystem behavior.
- Confine production changes to the russh client configuration builder (`build_russh_client_config`) and idle liveness parameters; no user-facing knobs or experimental features added.

## 2. Root Cause & Runtime Timing
- **Root Cause**: In [src-tauri/src/session/transport.rs](file:///D:/irain/shell_axon/src-tauri/src/session/transport.rs), russh client configuration previously specified `inactivity_timeout = Some(Duration::from_secs(300))` with no keepalive configuration (`keepalive_interval = None`). When an interactive SSH session produced no network traffic for 300 seconds, russh unilaterally terminated the transport stream, triggering `channel_stream_ended` in the PTY layer.
- **Correction**: Extracted private configuration construction into `build_russh_client_config()` with:
  - `inactivity_timeout`: `Some(Duration::from_secs(300))` (preserved fallback).
  - `keepalive_interval`: `Some(Duration::from_secs(30))` (SSH transport-level probe).
  - `keepalive_max`: `3` (maximum consecutive unanswered probes).
- **Runtime Timing Mechanics (pinned russh 0.60.3)**:
  - Keepalives are transport-level messages (`global_request`), never remote commands.
  - While healthy, server replies to keepalives (e.g. `SSH_MSG_REQUEST_FAILURE`) cause `self.common.received_data = true`, resetting `alive_timeouts = 0` and resetting `inactivity_timer` to 300s, sustaining idle sessions indefinitely.
  - If a peer becomes unresponsive without closing the TCP stream, probe 1 is sent at 30s (`alive_timeouts = 1`), probe 2 at 60s (`alive_timeouts = 2`), probe 3 at 90s (`alive_timeouts = 3`). At 120s, `alive_timeouts` reaches 4 (`alive_timeouts > keepalive_max`), and russh immediately terminates the connection with `russh::Error::KeepaliveTimeout` (~120s, well before the 300s fallback).

## 3. Dependency & Regression Test Scope
- **Cargo Dev-Dependency**: Added `tokio = { version = "1", features = ["test-util"] }` under `[dev-dependencies]` in [src-tauri/Cargo.toml](file:///D:/irain/shell_axon/src-tauri/Cargo.toml). Uses already locked `tokio 1.53.1` for virtual-time control (`pause()`, `advance()`, `resume()`) with zero production dependency or lockfile changes.
- **Regressions (4 passed, 0 failed, 0 ignored)**: In [src-tauri/src/session/transport/idle_liveness_tests.rs](file:///D:/irain/shell_axon/src-tauri/src/session/transport/idle_liveness_tests.rs):
  - `test_idle_connection_sustained_past_300s_with_keepalives`: In-memory duplex stream driven by `build_russh_client_config()`, concurrent bounded handshake in owned `SshTestFixture`, `for<'a>` lifetime-bound `LocalBoxFuture<'a, ()>`, virtual time paused post-handshake, advanced past 300s (to 600s), verifying channel roundtrip echo after idle threshold with Send-safe mutex assertion scope.
  - `test_unresponsive_peer_detected_by_keepalive_timeout_before_inactivity_fallback`: Server wrapped in `GatedStream`, suppressing responses post-auth without dropping or aborting peer; client reliably observed returning `russh::Error::KeepaliveTimeout` at fourth unresponded interval (~120s, tolerance <=130s) strictly before 300s fallback, while peer stream is verified still held open via pending drop acknowledgement `try_recv() == Err(TryRecvError::Empty)` and drop flag; cleanup acknowledges stream drop without repolling completed JoinHandle.
  - `test_fixture_cleanup_on_pre_pause_assertion_failure_reclaims_streams`: Validates through the real `run_fixture_test` execution path that an assertion failure occurring before `pause_time()` does not trigger erroneous `time::resume()` panic, preserves original assertion error, reclaims session handles without detaching, and proves actual transport stream drops via `Ok(Ok(()))` acknowledgement and drop flag while verifying Tokio runtime time state.
  - `test_fixture_cleanup_on_post_pause_assertion_failure_reclaims_streams`: Validates through the real `run_fixture_test` execution path that an assertion failure occurring after `pause_time()` restores virtual time, preserves original assertion error, reclaims session handles without detaching, and proves actual transport stream drops via `Ok(Ok(()))` acknowledgement and drop flag while verifying Tokio runtime time state can be paused/resumed again.

## 4. Verification Status: PASSED (scoped offline)
- **Status**: Codex reviewed the implementation and executed the offline checks. `_native03` passed all four actual protocol tests, with zero failures or ignored tests, plus changed-file formatting and source integrity checks. All 162 other baseline inputs remained unchanged.
- **Compiler evidence**: `_native02` actually passed `cargo check --offline --locked --lib`. `_native03` reused that individual successful gate only after verifying identical library inputs; its receipt explicitly labels this reuse. The changed test-only module was compiled and executed again.
- **Verification Runner**: Prepared task-specific offline runner at [.agy-orchestration/ssh-idle-liveness-implementation-20261110-02.verify.ps1](file:///D:/irain/shell_axon/.agy-orchestration/ssh-idle-liveness-implementation-20261110-02.verify.ps1) with SHA-checked AST extraction from immutable reviewed runner (`sftp-native-editor-revision-core-20261106-02.verify.ps1` SHA `E5159407C31377CE5BCD061146A206DD48E5E7A5201FF9876D21CC02B4C0638C`). Updated baseline verification iterates all frozen entries against job02 preflight, verifies `Cargo.lock` and task sources across gates, and records complete cleanup receipts on failure.
- **Deliverables Boundary**: The CURRENT accepted GUI EXE is `output/trial-sftp-20261109-01/shellaxon.exe` (not the outdated 20261027 program). All existing delivered binaries remain unchanged and do not yet include keepalive fix. Rebuilding application binaries is deferred until post-verification packaging.

## 5. Actual validation history and limits

- `_native01`: Full-repository `cargo fmt --check` reported preexisting differences in `api.rs`, `assistant/log_context.rs`, `assistant/mod.rs`, `lib.rs` and `runtime_profile.rs`. Those frozen files were preserved. Formatting was then scoped to the changed transport module and its new child; the full-repository format check is not claimed as passing.
- `_native02`: Library compilation passed. The healthy 600-second channel echo and both real failure-cleanup scenarios passed. The remaining timeout case reported 160 virtual seconds while a fixed advance/yield loop drove the clock; that failed attempt and its raw logs remain preserved.
- `ssh-idle-liveness-time-proof-repair-20261110-05` returned a CLI sign-in error before model execution and changed no files. Under the user's earlier AGY-unavailable fallback instruction, Codex changed only the failing test body. It now awaits the actual client future, letting virtual time advance when protocol tasks are idle, while retaining the exact `KeepaliveTimeout` and open-peer assertions. Its measured elapsed-time bound remains narrow at 119–130 seconds, allowing the timer's subsecond phase after authentication.
- `_native03`: All four regressions passed in 0.14 seconds of actual test execution. No production keepalive-policy change was needed for this last repair.

Raw final evidence is preserved at `.agy-worker-state/ssh-idle-liveness-implementation-20261110-02_native03.verification-receipt.json` and `.test-idle-liveness.log` under the same prefix. The reused compiler evidence is `_native02.cargo-check.log`. These checks use encrypted/authenticated in-memory SSH exchanges; this phase did not run a full Rust/frontend suite, a security scan, a real-server session or a new release build.

## 6. Cleanup and preservation

Both owned paths are now absent:

- `D:\irain\shell_axon\.agy-worker-state\ssh-idle-liveness-implementation-20261110-02.cargo-target`
- `D:\irain\shell_axon\.agy-worker-state\ssh-idle-liveness-implementation-20261110-02.fixtures`

| Attempt | Removed files | Removed directories | Inventoried bytes removed |
| --- | ---: | ---: | ---: |
| `_native01` | 0 | 1 | 0 |
| `_native02` | 6,538 | 1,131 | 2,275,971,373 |
| `_native03` | 4,509 | 793 | 1,957,247,801 |

Each attempt reused one dedicated cache across its checks. Raw evidence was saved before cleanup; the pinned functions checked actual child identity/exit/use, absolute paths and ancestor/descendant links, then inventoried everything before bottom-up deletion. These were disposable validation outputs, not user data. Source, `.git`, dependencies, programs, installers, trial profiles, backups including `target/_t11_bak`, and historical evidence remain preserved.

The existing trial EXE remains at SHA-256 `1DDDA8AC5EC49DEAE6B1205D088176857943CEE8538E801F66CE695DA438F5D1` and does not yet contain this source fix. AGY CLI currently needs renewed sign-in: run `agy` without arguments and complete login before subsequent delegation. No permission bypass was used in this phase.
