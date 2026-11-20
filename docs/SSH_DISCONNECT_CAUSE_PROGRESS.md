# SSH Disconnect Cause Feedback Progress & Verification Status

## 1. Actual Scope & Objective
- Provide precise, positive native SSH keepalive-timeout disconnect feedback to replace generic `channel_stream_ended` when peer responsiveness is lost.
- Deliver the smallest real native -> PTY actor -> authoritative SessionManager -> frontend presentation implementation.
- Preserve 30s probe / 3 max unanswered / 300s inactivity fallback configuration, transport lock hierarchy, authentication methods, SSH Agent isolation, SFTP subsystem semantics, port forwarding, and session/generation invariants.
- Positive native cause only: match `russh::client::DisconnectReason::Error(russh::Error::KeepaliveTimeout)` exclusively; no arbitrary strings or time-based guesses.
- Preserve benign termination classification: shell `exit` (exit status Some(0) or nonzero), remote channel close, explicit user cancellation (`cancelled_by_user`) remain benign.

## 2. Implementation Architecture & Data Flow

```
+---------------------------------------------------------------------------------------+
| SshClientHandler::disconnected                                                        |
|   - Matches DisconnectReason::Error(russh::Error::KeepaliveTimeout)                   |
|   - Sets connection-owned AtomicBool: keepalive_timeout_signalled = true              |
|   - Preserves russh default re-return Err(e)                                          |
+---------------------------------------------------------------------------------------+
                                           |
                                           v
+---------------------------------------------------------------------------------------+
| SshSessionHandle                                                                      |
|   - Retains same Arc<AtomicBool> keepalive_timeout_signalled                          |
|   - Cloned handles share signal; fresh/reconnected handles receive new unasserted flag|
+---------------------------------------------------------------------------------------+
                                           |
                                           v
+---------------------------------------------------------------------------------------+
| run_pty_actor (PTY actor task)                                                        |
|   - channel.wait() returns None:                                                      |
|       * cancel_token observed -> close_reason = "cancelled_by_user"                   |
|       * exit_status observed -> close_reason = "channel_stream_ended" (benign)         |
|       * keepalive signal true -> close_reason = "keepalive_timeout" (abnormal)         |
|       * otherwise -> close_reason = "channel_stream_ended" (abnormal fallback)        |
|   - Emits TerminalStateEvent with error_message = Some("keepalive_timeout")            |
|   - Invokes on_close_callback(session_id, generation, "keepalive_timeout")            |
+---------------------------------------------------------------------------------------+
                                           |
                                           v
+---------------------------------------------------------------------------------------+
| SessionManager::handle_pty_eof_closure_with_reason                                    |
|   - Validates current generation: gens.get(sid) == Some(gen)                          |
|   - Advances generation: next_gen = gen + 1                                           |
|   - Under sessions -> generations -> actors lock order, sets:                         |
|       * session.info.status = SessionStatus::Disconnected                             |
|       * session.info.generation = next_gen                                            |
|       * session.info.error_message = Some("keepalive_timeout")                        |
|   - Stale-generation events cannot overwrite or clear newer session state             |
+---------------------------------------------------------------------------------------+
                                           |
                                           v
+---------------------------------------------------------------------------------------+
| Frontend describeDisconnectReason & UI presentation                                   |
|   - Exact canonical match on lower === 'keepalive_timeout'                            |
|   - Primary Chinese text: '服务器长时间未响应，连接已断开'                             |
|   - Badge label: '响应超时' (Tab bar formats as '异常断开: 响应超时')                 |
|   - Heading: '终端连接已断开：服务器未响应'                                           |
|   - Technical detail: 'keepalive_timeout'                                             |
|   - Prefixed/arbitrary strings not upgraded to specific keepalive classification       |
+---------------------------------------------------------------------------------------+
```

## 3. Test Coverage Matrix

### Native Rust Tests (Target filter: `disconnect_cause`)
All 7 native tests defined in `src-tauri/src/session/transport/disconnect_cause_tests.rs`:
1. `test_disconnect_cause_real_keepalive_timeout_e2e_pty_event_and_callback`:
   Opens real encrypted channel on live in-memory server before gate engagement, attaches real `run_pty_actor`, engages server stream gate, pauses virtual time, advances virtual time through keepalive timer phase (bounded between 90s and 130s), observes real `KeepaliveTimeout` triggering `SshClientHandler::disconnected`, positive signal flip, PTY actor emitting `TerminalLifecycleState::Disconnected` with `error_message = Some("keepalive_timeout")`, callback invocation, and guaranteed teardown with virtual time restoration in `catch_unwind`.
2. `test_disconnect_cause_handler_signal_isolation_on_unrelated_disconnect_reasons`:
   Negative handler signal isolation testing `ReceivedDisconnect` (even with disconnect banner containing "keepalive_timeout"), `InactivityTimeout`, and generic `Disconnect` do not assert positive signal; only `Error(russh::Error::KeepaliveTimeout)` asserts signal and re-returns Err.
3. `test_disconnect_cause_fresh_handle_and_reconnect_signal_isolation`:
   Handle clones of the same physical connection share signal; fresh connection handle created via real encrypted session receives an independent unasserted signal.
4. `test_disconnect_cause_pty_unknown_eof_remains_generic_channel_stream_ended`:
   Executes real `run_pty_actor` over an encrypted SSH channel, closes the underlying test transport without an exit status or keepalive signal, and checks the final `channel_stream_ended` event and callback.
5. `test_disconnect_cause_pty_exit_status_precedence_over_keepalive_signal`:
   Sends only ExitStatus(0) or ExitStatus(42) to the actor's single encrypted channel, waits for the actual `Exit` event, then asserts the cause signal and closes the underlying transport. Checks final `Disconnected.exit_status`, `error_message = None`, and the `channel_stream_ended` callback.
6. `test_disconnect_cause_pty_cancellation_precedence_in_none_branch_and_command`:
   Executes real `run_pty_actor` with `PtyCommand::Close` and with `cancel_token`; asserts actor prioritizes benign command close (`closed_by_command`) and cancellation (`cancelled_by_user`) over generic EOF, emitting `error_message = None`.
7. `test_disconnect_cause_manager_generation_retention_and_stale_rejection`:
   Uses memory-only `SessionManager::default()` with a demo host, triggers the real reason-aware closure at G1, checks G2 reason retention in `get_session()` and `list_sessions()`, reconnects to G3, and verifies stale G1 closures cannot alter the new connected session. No network connection is made by this case.

### Preserved Original Four Native Idle Liveness Tests
In `src-tauri/src/session/transport/idle_liveness_tests.rs`:
1. `test_idle_connection_sustained_past_300s_with_keepalives`
2. `test_unresponsive_peer_detected_by_keepalive_timeout_before_inactivity_fallback`
3. `test_fixture_cleanup_on_pre_pause_assertion_failure_reclaims_streams`
4. `test_fixture_cleanup_on_post_pause_assertion_failure_reclaims_streams`

### Preserved Original Six Native PTY Tests
In `src-tauri/src/session/pty.rs`:
1. `session::pty::tests::test_event_serialization_contract`
2. `session::pty::tests::test_pty_session_handle_backpressure_and_validation`
3. `session::pty::tests::test_in_memory_event_sink_isolation`
4. `session::pty::tests::close_reason_benign_classification`
5. `session::pty::tests::test_terminal_state_event_exit_and_eof_semantics`
6. `session::pty::tests::test_abnormal_disconnect_reason_sanitization_and_bounding`

### Frontend Tests (Vitest)
1. In `src/__tests__/connectionFeedbackPresentation.test.ts`:
   - Exact canonical `keepalive_timeout` mapping: `userMessage = '服务器长时间未响应，连接已断开'`, `badgeLabel = '响应超时'`, `heading = '终端连接已断开：服务器未响应'`, `technicalDetail = 'keepalive_timeout'`.
   - Rejection of arbitrary prefixed strings (e.g. `prefixed_keepalive_timeout`) from specific upgrade.
2. In `src/__tests__/terminalLifecycleFeedback.test.ts`:
   - Active session `keepalive_timeout` terminal overlay with specific heading, technical detail, and manual reconnect button without automatic reconnect.
   - HostTabBar lifecycle badge displaying `异常断开: 响应超时` with error indicator conforming to `getHostDisplayState`.
   - SessionInfo refresh retention advancing generation, stale generation event rejection via reducer and UI, and clean reset on fresh reconnect.

## 4. Verification Status: OFFLINE_VERIFIED
- Accepted checkpoint: 2026-11-11, independently executed and reviewed by Codex.
- Frontend: default-parallel Vitest 884/884 passed, zero failed/pending/todo; svelte-check 0 errors and 0 warnings, from `_verify07` raw outputs.
- Native: library check exited 0; `_native08` ran all 7 disconnect-cause cases, the original 4 idle-liveness cases, and 6 PTY cases: 17 passed, 0 failed, 0 ignored. Scoped rustfmt check passed.
- Reuse: only successful frontend/library gates of `_verify07` were reused after pinned evidence hashes and unchanged compiled inputs were checked. That previous attempt as a whole failed and was not accepted; all native cases were executed again. Failed attempts and raw outputs remain preserved.
- Final receipt: `.agy-worker-state/ssh-disconnect-cause-implementation-20261110-02_native08.verification-receipt.json`. Eight gates passed (three explicitly `PASSED_REUSED`), source/binary integrity passed, and guarded cleanup completed before publication.
- Worker boundary: AGY prepared the implementation; the 20261111-05 attempt could not read files in headless mode and made no changes. Codex completed the focused test/runner repair and validation without changing AGY permissions.
- EOF fixtures close both owned I/O ends and observe real client-session completion before checking PTY termination. New actor cases retain task ownership and check teardown outcomes.
- Compiler output: the native library check retained 22 compiler warnings; this phase does not claim a warning-free Rust build.
- Cleanup: the dedicated `.cargo-target` and `.fixtures` directories are absent. Across three attempts, 4,258,638,736 bytes (about 3.97 GiB) of generated build/test outputs were removed after process-identity and full path/link checks. No user data was deleted. Sources, dependencies, backups, profiles, programs and raw evidence were retained.
- Packaged executable: `output/trial-keepalive-20261110-01/shellaxon.exe` remains SHA256 `8CA6E0878834C6596E996B2D125A6589D0836BB1933B62DB72B50FD007A1B410`. This source feature has not yet been packaged or tested in a new desktop binary.
- Limits: the specific explanation requires a positive native `KeepaliveTimeout` callback; unknown EOF retains its generic explanation. No security scan was performed, as requested.
- Metadata: only this document was updated after successful verification. Before/after document hashes are recorded in the Codex final review; compiled inputs remain identical to the accepted receipt.
