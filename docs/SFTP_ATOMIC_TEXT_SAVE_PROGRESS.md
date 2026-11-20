# SFTP Atomic Text Save Implementation Progress

## Current status — 2026-11-09

Under authorized job `sftp-real-text-save-enable-20261109-14`, real SFTP text editor REVIEWED SAVE is enabled in source on the native revision / operation review / approval path:
1. `src-tauri/src/api.rs`: `read_sftp_editor_text_impl` sets `save_supported: true` for real connected sessions after native revision read succeeds.
2. `src-tauri/src/session/sftp.rs`: `test_editor_revision_full_read_dto_and_owned_release` updated to assert truthful `!doc.is_demo && doc.save_supported` while preserving all byte, ownership, lease, and lifecycle assertions.
3. `src-tauri/src/api/docker_atomic_save_tests.rs`: job constants updated to `sftp-real-text-save-enable-20261109-14`; `test_docker_atomic_save_unicode_crlf_and_one_shot_replay_refused` asserts truthful `read1.save_supported == true`.
4. `src/services/tauriClient.ts`: stale phase comment updated above `saveSupported: d.saveSupported`.
5. `src/__tests__/sftpTextEditor.test.ts`: old false-capability test retained as truthful read-only fallback; added mounted-component coverage for (a) real native `saveSupported=true` enabling editing and dispatching review proposal with revision token, and (b) prepare refusal retaining the draft and displaying error without dispatching review/approval (new prepare-refusal unit example now tests actual known content-hash conflict, not server negotiation).
6. Existing path constraints remain strictly enforced: renderer still honors a false capability response as read-only; current native real read sets true on successful revision read, not a server-extension probe; existing native save path refuses unsupported extensions and preserves draft via existing feedback; rejection of mixed or non-standard newlines (`\r` without `\n`), and UTF-8 512 KiB byte limit.

### Verification and Receipt Evidence
Runner `.agy-orchestration/sftp-real-text-save-enable-20261109-14.verify.ps1 -Attempt final01` passed all gates (exit 0):
- **Frontend check**: `svelte-check` exited 0 (0 errors, 0 warnings).
- **Targeted Vitest**: 61 passed across 2 test files (23 in `sftpTextEditor.test.ts`, 38 in `sftpSaveFeedback.test.ts`, 0 failed, 0 pending, 0 todo).
- **Offline Rust tests**: 22 cases passed (20 subsystem tests + 1 total deadline test + 1 revision read DTO capability test).
- **Live Docker integration**: 5 cases passed against pinned OpenSSH container `shellaxon-e2e-sshd:sftp-atomic-20261109-08` (image ID `sha256:ca08efa03bc372433437d7a7c3b11ac6d61aaba53fb482eea76afdd0e3be7427`, nonce `run-c5ba852436bc`, container ID `4519d22b883a899916ce443136d55e69ac878eae46f15ebfad1b0238e76121b0`).
- **Total targeted Rust tests**: 27 passed (0 failed, 0 ignored).
- **Docker cleanup**: verified container stop and removal (absence verified via `docker ps -a --no-trunc --filter id=4519d22b883a899916ce443136d55e69ac878eae46f15ebfad1b0238e76121b0`); verified unused owned volumes `shellaxon-hostkeys-20261109-14-run-c5ba852436bc` and `shellaxon-files-20261109-14-run-c5ba852436bc` removed (0 retained volumes); reusable Docker image preserved.
- **Guarded cleanup**: 4,533 files and 804 directories deleted from dedicated target and fixtures directories; 1,956,341,227 bytes (about 1.82 GiB) regenerable build cache reclaimed; 0 user bytes touched; 0 retained paths.
- **Evidence paths**: `.agy-worker-state/sftp-real-text-save-enable-20261109-14.final01.verification-receipt.json`, `.agy-worker-state/sftp-real-text-save-enable-20261109-14.final01.cleanup-receipt.json`, `.agy-worker-state/sftp-real-text-save-enable-20261109-14.final01.verify.log`.

**Scope boundary notes**:
- Source-enabled feature only: this delivery enables the capability in source; existing trial executable binaries (e.g. `output/trial-20261027-01/shellaxon.exe`) remain unchanged historical artifacts and do not include these edits.
- Validation boundary: validation was performed against the isolated local OpenSSH Docker container fixture; real-host remote execution and manual end-to-end desktop confirmation remain distinct future validation steps. No new packet capture is claimed.
- Note this closes assertion/documentation issues while reusing hash-unchanged Rust 27-case evidence; independent Codex svelte-check completed with 0 errors/0 warnings and all 61 targeted frontend cases passed (23 editor, 38 feedback), recorded in `.agy-worker-state/sftp-real-text-save-review-closeout-retry-20261109-16.codex.frontend-verification.json`.

## Historical preparation status — 2026-11-09

Docker Desktop 4.98.0 is verified running with Engine 29.9.2 following the Windows reboot, and the pinned reusable image `shellaxon-e2e-sshd:ssh-sftp-integration-20261028-02` (exact sha256:cc90b506049ba3c13c2a5a46c10a314b2d42f92ffb63090f71087ebf321857eb) is verified present with zero running containers.

In focused first repair round `sftp-atomic-docker-integration-preparation-repair-20261109-03` (following Codex review `REPAIR_REQUIRED_BEFORE_LIVE_EXECUTION` on preparation job `sftp-atomic-docker-integration-preparation-20261109-01`), all eight findings (R1-R8) were addressed in edit-only mode.

In focused second repair round (addressing Codex review findings C1-C5 under `sftp-atomic-docker-integration-preparation-repair-20261109-03`), five concrete repairs were completed in edit-only mode:
1. **Conflict assertion (C1)**: In `src-tauri/src/api/docker_atomic_save_tests.rs`, asserted stable actual `Remote content SHA-256 hash changed` as the conflict reason from `manager.rs:315`, maintaining failed prepare, zero pending proposals in broker, and exact untouched remote bytes.
2. **SessionTracker lifecycle & discovery (C2)**: In `src-tauri/src/api/docker_atomic_save_tests.rs`, recorded returned session ID before status assertions; during teardown, discovers and closes all sessions created in the dedicated test state through existing `list_sessions`/`get_session` facilities bound to exact state and host; bounded setup/test (45s) and teardown (15s) with zero silently ignored errors or timeouts.
3. **Runner target/fixtures creation & outermost disposal (C3)**: In `.agy-orchestration/sftp-atomic-docker-integration-preparation-20261109-01.verify.ps1`, moved target, fixtures, and os-temp root creation inside the main `try` block after source/ancestor/process/headroom preflight; conservatively refused pre-existing target/fixtures roots; and added an outermost `try/finally` guaranteeing disposal of verify log streams even on receipt-write or finalizer failure, leaving nonzero exit status.
4. **Docker partial failure & volume tracking (C4)**: In `.agy-orchestration/sftp-atomic-docker-integration-preparation-20261109-01.verify.ps1`, tracked and persisted verified created volume identities (name, CreatedAt, Mountpoint, Driver, job and nonce labels); resolved candidate partially created containers by name to immutable ID under full ownership validation before teardown; re-checked exact immutable ID, image, job, nonce, and original mounts before container stop/rm; proved container absence via exact ID query returning none (or unambiguous typed Docker not-found); safely removed proven owned unused volumes or explicitly marked cleanup blocked/retained with reasons (no silent CLEANED); captured raw stdout/stderr to exclusive per-operation evidence files before throwing.
5. **Rustfmt compliance (C5)**: Manually applied all 6 rustfmt diff hunks to `src-tauri/src/api/docker_atomic_save_tests.rs`. All original `api.rs` prefix bytes remain byte-identical to baseline.

**This integration remains PREPARED / NOT RUN.** No compiler, Cargo, test, Docker, script, application launch or cleanup was executed in this repair round; no passes are claimed. Accepted baseline evidence remains 877 frontend / 103 targeted Rust cases. Real-host saving deliberately remains gated off (`save_supported=false`).

## Historical status — 2026-11-06

Codex completed the offline save-feedback and draft-recovery phase, `codex-sftp-save-feedback-20261106-05`. Native approvals now return typed save results with exact host/session/generation/path ownership. The text drawer preserves drafts after failure, uncertainty, disconnect and host changes; an explicit reread can bind the draft to the original host's new session ID or generation after reconnection. **Real-host saving remains disabled by the native capability flag until owned-container integration passes.**

Validation: **877 frontend tests in 46 files**, frontend type checking (0 errors / 0 warnings), native checking and **103 distinct targeted Rust tests** passed. Cleaned **2,298,867,320 bytes (about 2.14 GiB)** of this round's dedicated Cargo/test output after process and complete path/link checks. Source, existing applications/installers, dependencies, backups and raw evidence remain. No new trial EXE was built.

Docker Desktop was upgraded in place from 4.87.0 to **4.98.0.245422** after repeated native socket-startup failures. The official installer exited 0, but its current log explicitly requires a Windows restart for `HypervisorPlatform`. Per the user stop condition, Docker/engine validation and container integration have **not** been resumed, and Windows was not restarted automatically. Both Docker data disks and two settings files have verified offline backups (about **20.35 GiB**) at `C:\Users\raw\DockerDesktopBackups\codex-docker-upgrade-20261106-07`. Preserve those backups and the verified official installer. After the user restarts Windows, check engine/data loading, then continue owned-container atomic-save integration; real-host saving remains gated off.

## Historical coordinator closeout

**Job ID:** `sftp-atomic-write-coordinator-closeout-20261105-03`  
**Parent Job:** `sftp-atomic-write-coordinator-20261105-01`  
**Previous Repair Job:** `sftp-atomic-write-coordinator-repair-20261105-02`  
**Phase:** `INTERNAL_ATOMIC_WRITE_COORDINATOR_SECOND_REPAIR_CLOSEOUT`  
**Date:** 2026-11-05  
**Status:** VERIFIED PASSED (Full native coordinator facade in `SessionManager` repaired; redundant outer acquisition timeout removed to preserve phase-aware `PendingOpenUncertainty` with `reconnect_required() == true` and sticky `Indeterminate` gate; `test_coordinator_pending_rename_ack_cancellation` refactored with `fixture.spawn_task` registered ownership, bounded causal rename witness, `LocalDropWitness` alive-before / dropped-after assertions, and `coord_task.abort_and_await().await` without unowned handles; mechanical cache reuse verified with two-phase `-Phase Verify|Finalize` runner retaining cache across attempts and recording complete cumulative process ledger; `Finalize` verified writing exclusive final-decision marker first, binding AST-validated guard and cleanup functions from reference runner, and performing literal-path bottom-up cleanup of dedicated `.cargo-target` and `.fixtures` with 3,911,901,513 bytes regenerable cache deleted and 0 user bytes touched; all 31 runtime tests + 1 manager pre-dispatch rejection test passing offline; all 8 frozen files byte-identical; production save entry remaining strictly closed)

---

## 1. Scope & Objective

This closeout repair job focuses exclusively on addressing the three findings from the Codex review of previous repair job `sftp-atomic-write-coordinator-repair-20261105-02`:

1. **FIX1: Facade Acquisition Timeout Phase Loss**:
   - In `SessionManager::execute_atomic_sftp_text_write` (`src-tauri/src/session/manager.rs`), the outer `tokio::time::timeout_at(acq_cap, acq_fut)` previously caught acquisition timeouts and unconditionally created `PreDispatchInvalidContext`, which reported `reconnect_required() == false` even though a dispatched pending open channel had latched the gate to `Indeterminate`.
   - Repaired by directly awaiting `self.acquire_atomic_sftp_bundle_core(..., acq_cap).await` without a redundant outer timeout. `acquire_atomic_sftp_bundle_core` already accepts `acq_cap` and bounds all inner awaits under that cap, preserving genuine phase-aware errors (`PendingOpenUncertainty` with `reconnect_required() == true`).
   - Extended `test_coordinator_acquisition_only_expiration` with rigorous assertions: causal channel open count == 1, open witness received by mock server, exact returned `AcquisitionFailure(PendingOpenUncertainty)`, `destination() == None`, `reconnect_required() == true`, gate latched `Indeterminate`, zero writer wire operations, and repeat acquisition refused with `PendingOpenUncertainty`.

2. **FIX2: Owned Test Task Lifecycle & Bounded Witnesses**:
   - In `test_coordinator_pending_rename_ack_cancellation` (`src-tauri/src/session/sftp_atomic_runtime.rs`), replaced unowned raw `tokio::spawn` and unbounded `rename_notified.notified().await` with owned `fixture.spawn_task`, registering task ownership into fixture reapers so unhandled test panics cannot leak detached background tasks.
   - Replaced raw unowned `JoinHandle` check with a case-local `LocalDropWitness` RAII guard inside the task future, asserting that the future was alive (not dropped) while withheld at the rename ACK, and dropped exactly once upon `coord_task.abort_and_await().await`.
   - Bounded the causal rename witness under `tokio::time::timeout(Duration::from_secs(5), rename_notified.notified())`.
   - Preserved all core invariants: target file updated on peer before cancellation, zero second rename, zero remove, zero retry after cancellation, sticky `Indeterminate` gate, repeat acquisition refused, sibling independent SSH channel intact with exact payload echo, and fresh handle gate starting in `Idle`.

3. **FIX3: Mechanical Cache Reuse & Guarded Teardown Lifecycle**:
   - Implemented ONE new task-specific runner `.agy-orchestration/sftp-atomic-write-coordinator-closeout-20261105-03.verify.ps1` with separate entry points: `-Phase Verify` and `-Phase Finalize`.
   - `-Phase Verify`: Runs all required validation gates, records raw logs and verification receipts, tracks child process PIDs, start times, file times, durations, and exit codes into a cumulative process ledger (`sftp-atomic-write-coordinator-closeout-20261105-03.process-ledger.json`), exits nonzero on failure, and NEVER deletes or cleans in `finally`.
   - Reused ONE single dedicated target directory `.agy-worker-state/sftp-atomic-write-coordinator-closeout-20261105-03.cargo-target` across all attempts without accumulating duplicate caches.
   - Reported physical disk headroom honestly on drive D: (`15.38 GB` free, threshold `>= 10.0 GB`), never adding occupied cache to free space.
   - `-Phase Finalize`: Invoked ONCE after all verification gates passed. Writes an exclusive final-decision marker (`sftp-atomic-write-coordinator-closeout-20261105-03.final-decision.json`) BEFORE any cleanup; any subsequent `Verify` run fails closed immediately upon detecting this marker. Rehydrates all tracked child processes from the cumulative ledger, verifies natural exit and intact file time identity, checks system processes for active compilers or target use, validates AST hashes for reference runner functions (`CF5F343C...` for safety AST, `569B11B9...` for cleanup AST), builds a complete fixed inventory before first deletion (7,824 files / 1,336 directories / 3,911,901,513 bytes), and deletes allowlisted paths bottom-up with literal paths in a single PowerShell session. Persists cleanup inventory and receipt.

Production file save remains closed:
- `src-tauri/src/session/sftp.rs::execute_write_text` remains untouched and continues to refuse every non-demo save with byte-identical refusal.
- All 8 frozen files (`sftp_atomic.rs`, `writer.rs`, `sftp.rs`, `api.rs`, `transport.rs`, `session/mod.rs`, `Cargo.toml`, `Cargo.lock`) are byte-identical to their baseline SHA-256 hashes.
- Runtime production lines 1-900 of `src-tauri/src/session/sftp_atomic_runtime.rs` are byte-identical to baseline.

---

## 2. Verified Test Suite (31 Runtime Tests + 1 Manager Test)

### 2.1 Runtime Module Tests (`session::sftp_atomic_runtime::tests`)
All 31 tests passed cleanly offline with `--nocapture`:
1. `test_coordinator_success_through_native_facade` (ordered 11-op wire transcript verified)
2. `test_coordinator_invalid_budgets_and_identity_rejection`
3. `test_coordinator_concurrent_busy_no_extra_open`
4. `test_coordinator_liveness_drift_during_waits_fails_closed`
5. `test_coordinator_precommit_failure_cleanup_variants` (Parts A-E covering CleanlyRemoved, Retained, NotCreated, UnknownOwnership, RemovalUncertain)
6. `test_coordinator_single_total_deadline_enforcement`
7. `test_coordinator_unpolled_future_zero_write_safe_release`
8. `test_coordinator_polled_dropped_while_write_held_latches_indeterminate`
9. `test_coordinator_commit_dispatched_uncertain_loss_of_ack`
10. `test_coordinator_root_deadline_not_reset_held_acquisition_and_held_writer`
11. `test_coordinator_acquisition_only_expiration` (FIX1: verified causal open count == 1, open witness, exact `PendingOpenUncertainty`, `reconnect_required() == true`, sticky gate `Indeterminate`, 0 wire ops, repeat acquisition refused)
12. `test_coordinator_pending_rename_ack_cancellation` (FIX2: verified `fixture.spawn_task` owned task, bounded causal rename witness, `LocalDropWitness` alive-before / dropped-after assertions, `coord_task.abort_and_await().await`, target mutated on peer, 0 second rename/remove/retry, sticky gate `Indeterminate`, repeat acquisition refused, sibling echo intact, fresh handle idle)
13. `test_acquisition_budget_validation_pre_dispatch`
14. `test_acquisition_endpoint_mismatch_rejected`
15. `test_held_client_mutex_deadline_releases_gate_to_idle`
16. `test_bundle_drop_releases_adapter_before_gate`
17. `test_single_ownership_concurrent_acquisition_busy`
18. `test_explicit_channel_open_failure_releases_gate_to_idle`
19. `test_subsystem_refusal_explicit`
20. `test_subsystem_no_ack_times_out`
21. `test_subsystem_early_data_fails_closed`
22. `test_subsystem_close_before_success_fails_closed`
23. `test_absent_or_invalid_extensions_refused`
24. `test_held_sftp_init_no_version_timeout_local_teardown`
25. `test_actual_late_open_after_future_drop_sticky_uncertainty_no_extra_opens`
26. `test_pending_open_timeout_sticky_uncertainty_no_extra_opens`
27. `test_native_session_drift_before_and_during_waits_fails_closed`
28. `test_post_return_live_context_invalidation`
29. `test_acquired_channel_failure_preserves_other_channels_on_same_handle`
30. `test_task_reap_harness_regressions`
31. `test_acquisition_guard_interleaving_refusal_does_not_clear_subsequent_owner`

### 2.2 Manager Pre-Dispatch Rejection Test
- `session::manager::tests::test_manager_acquire_atomic_bundle_pre_dispatch_rejections`: PASSED (verified rejection of nonexistent session, generation 0, zero budget, budget > 15s, held sessions write lock fail closed, held generations write lock fail closed, held transport handle lookup timeout).

---

## 3. Frozen File Hashes (Unmodified Baseline Integrity)

| File | Baseline SHA-256 Hash | Verification Status |
|---|---|---|
| `src-tauri/src/session/sftp_atomic.rs` | `848A50DD8230DCDA58C40265C3C22CFBB8FAEAA6C7C65FD4B5F992A484B17AF3` | Verified byte-identical |
| `src-tauri/src/session/sftp_atomic/writer.rs` | `0F27FE556DF14E55716CEB35163554FFB04F0DFCA557F27F38F8F14DB4C378A1` | Verified byte-identical |
| `src-tauri/src/session/sftp.rs` | `F2CAEF307C083C536C3468C3E34A39CB9D5BBDF26E3F70ACC58DA071A9E6903E` | Verified byte-identical |
| `src-tauri/src/api.rs` | `31AB74F1200F4A94D8C95ECE57BEF18DD27805CDB7A49D375DC7B5A5B49205B9` | Verified byte-identical |
| `src-tauri/src/session/transport.rs` | `2ED902B1A4942D43EE88A2F86496BAEA50DB47A7BF52032540F6BD179142A3BD` | Verified byte-identical |
| `src-tauri/src/session/mod.rs` | `9621052FEC5EC35450C9AB53BA82AC6DD10326E8234640D3064D2B2F09A5B756` | Verified byte-identical |
| `src-tauri/Cargo.toml` | `FF82AAC1AEBD14B3035DB1EC9B877769F69AD1718E40A68496819674E4DFCD09` | Verified byte-identical |
| `src-tauri/Cargo.lock` | `8DEEF3F519FA08C691D6A3726EB77297D5CCF8A4ED1CB3EB3F6BD03FADBE72EF` | Verified byte-identical |
| Runtime production prefix (lines 1-900) | `75F31801A17ED0A78C019C96D81C3E641A5208507E3187F98F660B8314D20D4B` | Verified byte-identical |
| Runtime production prefix (33,575 bytes, LF) | `AB81EDC098A5555FCA53AC7EA76ECB7289F6B5906F78B85A4086901D48B11E55` | Verified byte-identical |

---

## 4. Modified & Orchestration Files

| File | SHA-256 Hash | Purpose |
|---|---|---|
| `src-tauri/src/session/manager.rs` | `45A2C42A2F913792ACA1D8B9A81F1427B13371DADD7D5F7CB92A6FF9771AF80D` | Direct await of `acquire_atomic_sftp_bundle_core` preserving phase-aware acquisition errors |
| `src-tauri/src/session/sftp_atomic_runtime.rs` | `0534736348605E3003254019D1EE82D595022B3D1A07B45475C3DBC95A28DF4B` | Enhanced assertions in `test_coordinator_acquisition_only_expiration`; owned lifecycle refactor in `test_coordinator_pending_rename_ack_cancellation` |
| `.agy-orchestration/sftp-atomic-write-coordinator-closeout-20261105-03.verify.ps1` | `7F6E4A28EF0AE3F4426EEFB6F60FAFC5DE6370B309A4D3B438D19CE19036FBC6` | Dedicated Verify/Finalize runner with cumulative process ledger, single reused cache, and AST-bound guarded cleanup |

---

## 5. Finalization & Cleanup Receipt

- **Final Decision Marker:** `.agy-worker-state/sftp-atomic-write-coordinator-closeout-20261105-03.final-decision.json` (Status: `FINALIZED`, Decision: `PASSED`).
- **Post-Finalize Fail-Closed Check:** Verified that executing `-Phase Verify` post-finalization immediately fails closed with exit code 1.
- **Reference Runner AST Validation:**
  - Full script: `165D7AA6C6726E6115F67F061F5B241C9A0B6F7F4B5951F2210C51D2A4EB6975` (Verified match)
  - `Assert-ProcessSafetyAndNoActiveUse` AST: `CF5F343C33D8565501587640D1D3687E6E96BB65D159ACC381D796DCB8A0D609` (Verified match)
  - `Invoke-GuardedCleanup` AST: `569B11B926E7FFF0E57A6BBA2F1B00ABF7692998ED09945AF9C41534488269D1` (Verified match)
- **Tracked Process Rehydration:** 4 child processes (rustfmt, cargo check, runtime tests, manager test) rehydrated from cumulative ledger, all verified naturally exited with intact FILETIME identities.
- **Authoritative Cleanup Receipt:** `.agy-worker-state/sftp-atomic-write-coordinator-closeout-20261105-03.cleanup-receipt.json`
  - Targets cleaned: `.agy-worker-state/sftp-atomic-write-coordinator-closeout-20261105-03.cargo-target` and `.agy-worker-state/sftp-atomic-write-coordinator-closeout-20261105-03.fixtures`
  - Total files deleted: 7,824
  - Total directories deleted: 1,336
  - Reclaimed bytes: 3,911,901,513 bytes (3.64 GiB) of regenerable build cache
  - User data deleted: 0 bytes
  - Preserved: All source code, dependencies, deliverables, historical logs/evidence, and source backups (`target/_t11_bak`).

---

## 6. Phase 1: Native Revision Token Registry Core (`sftp-native-editor-revision-core-20261106-02`)

**Job ID:** `sftp-native-editor-revision-core-20261106-02`  
**Validation Job ID:** `sftp-native-editor-revision-validate-20261106-03`  
**Architectural Repair Job ID:** `sftp-native-editor-revision-core-auto-repair-20261106-04`  
**Test/Runner Repair Job ID:** `sftp-native-editor-revision-test-runner-repair-20261106-06`  
**Validation Retry Job ID:** `sftp-native-editor-revision-validate-retry-20261106-07`  
**Documentation Attempt Job ID:** `sftp-native-editor-revision-phase-closeout-20261106-08` (terminal provider error; not accepted as a successful worker run)  
**Documentation Closeout:** Codex, `codex-sftp-native-editor-revision-closeout-20261106-11`, following the user's explicit instruction to take over this documentation/planning round; no tests or builds rerun.  
**Date:** 2026-11-06  
**Status:** VERIFIED & ACCEPTED (Crate-private in-memory bounded original text revision model verified offline; all 4 validation gates passed: scoped rustfmt check passed, cargo check --lib --locked --offline passed with 98 raw warnings, all 12 pure unit tests passed cleanly with 30 test warnings; original test assertion in `test_unchanged_snapshot_matches_and_attribute_drift` repaired and retry verified; initial and final source hashes byte-identical; authoritative guarded cleanup reclaimed exactly 6,825,207,668 bytes across 8,394 files and 1,346 directories with 0 user bytes deleted; accepted by Codex review `ACCEPTED_NATIVE_REVISION_CORE_OFFLINE_PHASE`; production save entry remaining strictly closed)

### 6.1 Phase 1 Architectural Implementation & Repair Closeout
- **Pure crate-private memory model:**
  - Implemented `src-tauri/src/session/sftp_text_revision.rs` containing `SftpRevisionContext`, `SftpFileAttributes`, `SftpTextReadSnapshot`, `SftpTextRevisionRecord`, and `SftpTextRevisionRegistry`.
  - Registered via crate-private `pub(crate) mod sftp_text_revision;` in `src-tauri/src/session/mod.rs`.
  - Pure in-memory state with supplied snapshot evidence: this module records and validates supplied metadata rather than performing wire reads, remote preservation, or remote filesystem write operations.
  - Zero external exposure: zero serde `Serialize`/`Deserialize` derives or IPC exposure; zero remote or local filesystem I/O; zero async runtimes, background threads, or timers.
  - Native session caller authority required; frontend cannot mint, deserialize, or inject revision evidence or tokens.
- **Invariant encapsulation & constructor validation:**
  - All invariant-bearing fields in `SftpRevisionContext`, `SftpFileAttributes`, `SftpTextReadSnapshot`, and `SftpTextRevisionRecord` are strictly private with read-only immutable accessors.
  - Validated `SftpRevisionContext::new` constructor enforces positive generation, absolute canonical paths without aliases (`//`, trailing `/`, root `/`, `.`/`..`), and rejects NUL bytes across all identity/endpoint strings.
  - Removed unchecked raw record lookup (`get`) and bypass shortcut (`from_single_read`) from production code. Callers must supply validated context via `lookup_validated` / `lookup_validated_cloned`.
  - Fake clocks, failing entropy sources, deterministic RNG test utilities, and factory injection (`with_clock_and_entropy`) are strictly gated under `#[cfg(test)]` and private scope; production construction uses `SftpTextRevisionRegistry::new()` with `SystemRevisionClock` and `OsEntropySource`.
- **Minimum trustworthy POSIX attribute evidence:**
  - Consistent with the existing atomic writer (`TargetFingerprint`), snapshots reject missing metadata (size, mode, uid, gid, mtime) with typed `RevisionError::MissingMetadata` rather than treating absent metadata as `None == None` equality.
  - Enforces regular file mode bits (`(mode & S_IFMT) == S_IFREG`) and absence of special mode bits (`(mode & POSIX_SPECIAL_BITS_MASK) == 0`).
  - Pre/post read consistency verification: strictly compares size, permissions, uid, gid, mtime between pre-read and post-read attribute evidence; post attribute size must match exact UTF-8 byte count.
- **Checked monotonic freshness, capacity & active collision refusal:**
  - Checked monotonic deadline construction with typed failure `RevisionError::ExpiryOverflow` (no overflowing fallback arithmetic).
  - Enforces hard capacity caps (64 global, 16 per session/generation) with expiry-only pruning; preserves existing live tokens on capacity saturation.
  - Active-token collision refusal: refuses token collision with typed `RevisionError::TokenCollision` instead of overwriting existing records; verified via deterministic RNG test that first record remains intact.
- **Guarded offline validation runner repaired:**
  - `.agy-orchestration/sftp-native-editor-revision-core-20261106-02.verify.ps1` prepared and syntax validated via PowerShell `Parser.ParseFile` (0 errors).
  - Preflight validates exact project root, allowlisted targets, ancestor reparse points, and invocation suffix BEFORE creating any log, directory, or child process.
  - Rejects unapproved pre-existing target/fixture directories. The successful retry reused the one owned cache only after pinned inventory/approval and exact file metadata, path/link, and active-process checks; final cleanup used a fresh full inventory.
  - Retains real Process objects and exact mutable tracked record references using plain hashtables without OrderedDictionary conversion loss.
  - Process safety checks require natural exit, observed terminal ExitCode, creation FILETIME identity, fail-closed CIM process inventory scan, and inspects command lines of ALL processes (not only compilers) for target references.
  - Source integrity gate validates initial vs final source hashes and fails closed if any source file is missing or drifted.
  - Failure handler persists structured receipts with FAILED and NOT_RUN gates, parsing actual passed/failed/ignored test counts before handling a nonzero test exit.
  - Cleanup failure reports honest partial counts and retained target paths without reporting false success.
- **Test assertion repair & retry:**
  - In initial validation run `sftp-native-editor-revision-validate-20261106-03`, Gate 3 failed with exit code 101 due to a test assertion panic in `test_unchanged_snapshot_matches_and_attribute_drift` (at line 1668): `assertion failed: matches!(original.check_conflict(&drifted_size_snap), Err(RevisionConflict::SizeMismatch { expected: 17, actual: 999 }))`.
  - The production conflict checker correctly prioritizes content SHA-256 hash mismatch before size mismatch; when both content and size drift, `ContentHashMismatch` is returned.
  - Repaired in `sftp-native-editor-revision-test-runner-repair-20261106-06` to assert `RevisionConflict::ContentHashMismatch` with expected and actual content hashes while explicitly asserting the 17-byte and 999-byte size accessors.
  - Retried in `sftp-native-editor-revision-validate-retry-20261106-07` where all 12 unit tests passed cleanly.

### 6.2 Verified Offline Validation Suite (12 Unit Tests, 4 Gates)
All 4 validation gates passed cleanly offline in `sftp-native-editor-revision-validate-retry-20261106-07`:
- **Gate 1: Scoped rustfmt check:** Exit code 0, PASSED (`rustfmt --check --edition 2021 --config skip_children=true src-tauri/src/session/sftp_text_revision.rs src-tauri/src/session/mod.rs`).
- **Gate 2: Scoped cargo check:** Exit code 0, PASSED (`cargo check --manifest-path src-tauri/Cargo.toml --target-dir .agy-worker-state/... --locked --offline --lib`). Raw compiler warning count: 98 lib warnings (project-wide cumulative warnings, not newly introduced-only; no cargo fix run).
- **Gate 3: Revision module unit tests:** Exit code 0, PASSED (`cargo test --manifest-path src-tauri/Cargo.toml --target-dir .agy-worker-state/... --locked --offline --lib session::sftp_text_revision::tests`). Raw compiler warning count: 30 lib-test warnings.
  1. `session::sftp_text_revision::tests::test_exact_byte_hash_unicode_and_newlines` (ok)
  2. `session::sftp_text_revision::tests::test_empty_valid_file` (ok)
  3. `session::sftp_text_revision::tests::test_invalid_utf8_nul_oversize_nonregular_inconsistent_never_mint` (ok)
  4. `session::sftp_text_revision::tests::test_context_field_mismatches_and_invalid_inputs` (ok)
  5. `session::sftp_text_revision::tests::test_expiry_at_boundary_and_monotonic_fake_time` (ok)
  6. `session::sftp_text_revision::tests::test_global_and_per_owner_capacity_preserving_old_live_tokens` (ok)
  7. `session::sftp_text_revision::tests::test_expiration_releases_capacity` (ok)
  8. `session::sftp_text_revision::tests::test_explicit_context_and_generation_revocation_isolation` (ok)
  9. `session::sftp_text_revision::tests::test_opaque_token_uniqueness_and_entropy_failure_fail_closed` (ok)
  10. `session::sftp_text_revision::tests::test_active_token_collision_refused_preserving_existing_record` (ok)
  11. `session::sftp_text_revision::tests::test_same_size_same_mtime_changed_content_conflict` (ok)
  12. `session::sftp_text_revision::tests::test_unchanged_snapshot_matches_and_attribute_drift` (ok)
  - Summary: 12 passed, 0 failed, 0 ignored (651 filtered out).
- **Gate 4: Source hash integrity verification:** PASSED (Initial and final source hashes byte-identical for `src-tauri/src/session/sftp_text_revision.rs`, `src-tauri/src/session/mod.rs`, and `docs/SFTP_ATOMIC_TEXT_SAVE_PROGRESS.md`).

### 6.3 Raw Evidence & Authoritative Guarded Cleanup
- **Codex Review & Acceptance:**
  - Status: `ACCEPTED_NATIVE_REVISION_CORE_OFFLINE_PHASE` (`.agy-worker-state/sftp-native-editor-revision-validate-retry-20261106-07.codex-review.json`, SHA-256: `459A41401A9D92BAAFE09ED9778EAC34FBA6435D67E6151C6A425C59E3CBFDA2`).
  - Phase Closeout: `ACCEPTED` (`.agy-worker-state/sftp-native-editor-revision-core-20261106-02.phase-closeout.json`, SHA-256: `86A31A5C1C6E9419E7519E532E90C4E41FCA3F659CAAC86E68586E1ECCA2CDE6`).
- **Raw Runner Logs & Receipts (SHA-256 Hashes):**
  - Every suffix below belongs to the exact prefix `.agy-worker-state/sftp-native-editor-revision-validate-20261106-03_retry07` (for example, `.agy-worker-state/sftp-native-editor-revision-validate-20261106-03_retry07.test-revision.log`).
  - `.fmt.log`: `92A7D63AA02284782B9AC99F672A8CBD9DCFE3FF8014DF42BC57A7AA2F127768`
  - `.cargo-check.log`: `4DF420839DB803422EB47C8E8427888C60ED1A6AB1B6D5E22A8F16BDADA580B2`
  - `.test-revision.log`: `E8177E2D4F66D0FEE88D1A430C7ABF8BE063C92D3153ABC2EF6EF63CD7228001`
  - `.verify.log`: `F90BAFFAD25F79CA83B1E18C502FE8D6072EA86A7CD9A0B8CCD3DB9177986BF6`
  - `.verification-receipt.json`: `3546907B73631DCEDE01F0A5296C8E86FBBF127CE5B7E943B56E2FD84C503724`
  - `.cleanup-receipt.json`: `F802046C5984F08A753F62CAE799BA5E4305A2592BFA0AB3F25787A49BFFADB0`
  - `.cleanup-inventory.json`: `F1519BDA699457B605E0450BF6477A7BDE58E6DA2E6045C16FFC1680400D12A0`
- **Authoritative Guarded Cleanup Receipt:**
  - Status: `INDEPENDENTLY_CONFIRMED_COMPLETED`.
  - Cleaned targets: dedicated `.agy-worker-state/sftp-native-editor-revision-validate-20261106-03.cargo-target` and `.agy-worker-state/sftp-native-editor-revision-validate-20261106-03.fixtures`.
  - Total files deleted: 8,394.
  - Total directories deleted: 1,346.
  - Reclaimed regenerable bytes: 6,825,207,668 bytes (~6.36 GiB).
  - User data deleted: 0 bytes.
  - Natural exit verified across all 3 tracked child processes with intact FILETIME identity; zero active target references detected.
  - Preserved: All source code, dependencies, `.git`, node_modules, runnable binaries, installers, resources, source backups (`target/_t11_bak`), and review/test evidence.

### 6.4 Phase 1 Scope at Closeout (Historical; Current Integration in 6.6)
- **Pure Memory Model with Supplied Evidence Only:** This module operates strictly on supplied memory snapshots. It does NOT perform actual SFTP wire protocol reads, wire stat requests, SftpManager lifecycle hook integration, or `TextTicket` state machine bindings.
- **No Production SFTP Wire-Read Integration Yet:** Actual SFTP read callers in `sftp.rs` (`read_file`) do not yet construct snapshots or register revision tokens.
- **No Active Session Lifecycle Registry Binding Yet:** Session manager disconnect and reconnect lifecycle hooks do not yet invoke revision registry invalidation.
- **No IPC, Text-Ticket, or Frontend Integration:** Crate-private scope preserved; zero IPC commands or frontend capabilities modified.
- **No Remote POSIX Metadata Preservation Performed:** This module records and compares POSIX metadata supplied by callers; it does not perform remote `fsetstat`/`chmod`/`chown` modifications or preserve metadata on remote storage.
- **No Distributed Compare-And-Swap (CAS):** SFTP v3 provides no atomic CAS or conditional overwrite primitives. Optimistic conflict detection is local preflight detection only.
- **No Stable Remote Inode Identity Guarantees:** Does not rely on or assert remote inode persistence across reconnects or server filesystem changes.
- **No Complete ACL / xattr / Hardlink Preservation:** This core records and compares supplied standard POSIX mode bits, UID, and GID; it performs no remote metadata preservation and claims no ACL, extended-attribute, or hardlink fidelity.
- **No General Rollback Mechanism:** Conflict detection aborts before wire dispatch; no remote undo/rollback transaction is claimed.
- **Production Save Entry Strictly Disabled:** `src-tauri/src/session/sftp.rs::execute_write_text` remains 100% hard-refused; real remote writing is not enabled.
- **No Trial Binary Packaged or Application Launched:** Runtime deliverables remain untampered; no trial binary built, packaged, or launched.
- **All other files frozen:** `TextTicket`, `SftpManager` lifecycle and read APIs, `api.rs`, frontend UI, capabilities/proposals, dependencies, and lockfiles remain completely untouched.

### 6.5 Native SFTP Read With Revision: Preserved Plan (Implemented Offline; See 6.6)

**Outcome:** A crate-private native read returns the exact UTF-8 content together with its opaque revision token. The existing public preview remains unchanged, and production overwrite remains disabled. This section preserves the original plan and its source facts at planning time; subsequent implementation and actual offline evidence are recorded in 6.6.

**Source facts at planning time:**
- `SftpManager` (`sftp.rs`) has no revision store yet. Its `read_file` returns `Result<String, String>`; production preview reads bounded bytes without registering a revision. `api.rs::read_sftp_file` forwards that String contract.
- `SftpTextRevisionRegistry.records` is keyed by opaque token, not by path. Silently issuing an inaccessible token on every existing preview would waste the 64-global/16-owner capacity and could break later reads.
- Native `SshSessionHandle` provides host/session/generation, cancellation/disconnection flags, connection time, and the `endpoint()` accessor. Request-supplied identity or an old cloned session record is insufficient authority.
- `SessionManager::disconnect_session` invalidates the old native generation before SFTP cleanup. `reconnect_session` currently calls full SFTP cleanup before its later state transition; this ordering must be addressed before adding revision publication. `handle_pty_eof_closure` advances the generation without calling SFTP cleanup.
- Existing SFTP cleanup applies through a generation bound (`<=`); the pure revision core's `revoke_context` and modeled lifecycle helpers match one exact generation. They are not interchangeable.

**Minimum implementation scope:**

| File | Proposed change |
|---|---|
| `src-tauri/src/session/sftp.rs` | Own the bounded native revision store; add an explicit crate-private read-with-revision result/helper and lifecycle revocation glue. Preserve existing `read_file`, demo preview, tickets, transfers and real-save refusal. |
| `src-tauri/src/session/manager.rs` | Provide the native read facade, bounded authority checks and final publication boundary. Make disconnect/reconnect/EOF invalidate old read authority before cleanup, preserving newer generations and unrelated sessions. |
| `src-tauri/src/session/sftp_text_revision.rs` | Add only the narrowly needed revoke-through-generation operation if required by that lifecycle contract; retain exact-generation APIs, token-keyed ownership, TTL and capacity semantics. |
| `docs/SFTP_ATOMIC_TEXT_SAVE_PROGRESS.md` | Record actual implementation/verification facts after the next stage; retain this stage's evidence and history. |

**Read and publication contract:**
1. Resolve the current live native handle from `SessionManager`; derive host, endpoint, session ID, generation and connection instance there. Reject demo or stale contexts for this production-only helper. Keep existing String-only previews on their original path.
2. Use one absolute monotonic operation deadline covering client/channel acquisition, asynchronous locks, metadata, reads, file close and final publication. Bound synchronous lock access with fail-closed `try_*` checks rather than relying on the blocking `with_active_session` helper. Hold no registry mutex across network awaits, and report lock/poison errors without `unwrap` panics.
3. Read through a read-only open handle. Capture metadata on that same handle before and after reading, bound bytes to 512 KiB, verify EOF, and pass the exact bytes plus complete metadata to `SftpTextReadSnapshot::from_verified_read`. Do not normalize newlines or substitute missing mode/UID/GID/mtime values.
4. Require a normalized absolute path and an explicit final-component symlink/type policy with pre/post path checks. Same-handle metadata binds the bytes to the opened file; matching path attributes do not prove a stable remote inode or atomic pathname identity. No SFTP compare-and-swap guarantee is claimed; eventual saving must independently revalidate its target.
5. After successful read and resource close, recheck current native status, generation, host, endpoint, connection instance and cancellation. Serialize final token insertion with lifecycle invalidation in a consistent short lock order (sessions, generations, revision store). The read-to-publication gap must not permit a disconnected or superseded read to mint after cleanup. A publication that wins first must be invalidated when disconnect wins next.
6. Use a captured generation cutoff for cleanup; an old completion must never clear newer-generation records. Explicit full close can revoke the session only after its native authority is invalidated. Include EOF and abnormal disconnect paths, not only the explicit Disconnect button.
7. Return content and token only to the native caller that requested this explicit read. Do not change IPC, add frontend fields, issue tickets, request approval, call AI, or enable any remote write in this stage.

**Implementation prerequisite to verify:** The shared production SFTP client's acquisition and cancellation/close behavior must be inspected under a held/late response. If a dropped or timed-out read could leave a shared client unusable, use an owned read channel and bounded teardown for this helper, preserving sibling channels. Do not require atomic-rename/fsync extensions merely to read, or change the already accepted atomic protocol/writer/coordinator to obtain a read client. Choose the narrowest proven approach before wiring the helper into a native facade.

**Offline acceptance cases:**
- Successful wire read returns byte-identical Unicode/newline/empty content and one token bound to the native context; a later different body with equal size/mtime conflicts.
- Missing metadata, nonregular/symlink policy refusal, size/attribute drift, invalid UTF-8, NUL, oversize or a path replacement detected by the chosen checks produces no token. Do not claim to detect a concurrent replacement that the protocol cannot distinguish.
- Hold acquisition, client lock, metadata, read or close replies at causal barriers: one total deadline still applies; timeout/cancellation returns no usable revision, performs bounded owned cleanup and preserves an independent sibling channel.
- Pause a completed read immediately before publication, then disconnect/reconnect/EOF: releasing the read cannot mint. Test the opposite order as well: an already published token is invalidated.
- Delayed cleanup through an old generation removes old records while preserving newer generations and other sessions. Full close, registry saturation, entropy failure and lock-unavailable paths return accurate outcomes.
- Repeated existing String-only previews neither issue hidden tokens nor change their original contract. Real `execute_write_text` remains hard-refused; no write packets are dispatched.
- Test fixtures own every spawned task and prove bounded exit on both success and assertion/timeout failure; no detached mock servers or blocking-lock threads remain.

**Verification and preservation for that future stage:** Run only the new targeted native/read/lifecycle regressions, the 12 revision-core tests if that module changes, and affected existing lifecycle cases plus scoped format/check gates. Use one `.agy-worker-state/<job>.cargo-target` and an owned fixture root, check physical disk headroom, reuse the cache across checks and retain raw exits/counts/evidence. After the last required check, verify exact paths, all ancestors/descendants for links, and actual process identities/use before literal bottom-up cleanup in one PowerShell session. Preserve source, `.git`, dependencies/node_modules, runnable binaries/installers/resources, source backups including `target/_t11_bak`, and all review/history evidence; report cache bytes separately from user data. That preceding documentation-only closeout ran no tests or builds; subsequent implementation validation is recorded in 6.6.

**Later stages still required:** Bind the returned token to editor/ticket ownership and reviewed content; perform fresh conflict checks before execution; connect authorized tickets to the accepted atomic writer/coordinator; implement editor feedback and offline end-to-end regressions; then explicitly gate real saving and local-container/runtime validation. None of those stages is enabled by the present plan. Whole-project security scanning remains deferred until functional development is complete.

### 6.6 Phase 2: Native Read, Revision Publication and Session Lifecycle

**Implementation owner:** Codex, after AGY job `sftp-native-read-revision-lifecycle-20261106-01` ended with provider HTTP 503 and no workspace edits.  
**Implementation/validation job:** `codex-sftp-native-read-revision-20261106-02`  
**Status:** IMPLEMENTED AND VERIFIED OFFLINE. This is a crate-private native preparation path; it is not exposed through IPC or the current trial UI, and real text overwrite remains refused.

**Implemented behavior:**
- Added `SessionManager::read_sftp_text_with_revision`, returning exact content, an opaque token and its native context. Ordinary `read_sftp_file` / `SftpManager::read_file` retain their String-only contract and never silently consume revision capacity.
- The reader opens an owned read-only SFTP channel, speaks bounded SFTP v3 with one outstanding request and explicit response IDs, and accepts a server with no rename/fsync extensions. It shares the existing per-handle gate with future atomic writes; the existing protocol adapter, writer, coordinator and transport implementations were not modified.
- The wire sequence checks the final path component with LSTAT, opens with READ flags only, captures FSTAT before and after reading through that same handle, rechecks the path, and requires a confirmed SFTP file CLOSE. Bytes remain unchanged, including Unicode and CRLF; the 512 KiB, UTF-8/NUL and complete regular-file POSIX metadata rules apply.
- One monotonic deadline covers native handle lookup, client lock, channel/subsystem acquisition, each packet, close and publication. Known channels queue only their own SSH Close; a failed or unconfirmed channel open/close latches the gate to require reconnection. Future drop queues a nonblocking known-channel close when possible and creates no detached cleanup task of its own.
- Final native status/generation/host/connection/cancellation verification and token insertion run under the native lifecycle lock order. A failed final publication check removes the just-created token. No registry mutex is held across network awaits.
- Explicit disconnect and EOF synchronously revoke through the captured old generation. Reconnect invalidates the old native status before asynchronous cleanup and cleans only through its captured cutoff. A completed old read cannot publish after EOF/reconnect; older cleanup preserves newer-generation and unrelated-session records.
- Added `revoke_through_generation` without changing exact-generation registry APIs, expiry, ownership checks or capacity behavior. If lifecycle revocation cannot access the registry, native revision preparation fails closed with an explicit restart-required error; it does not silently report successful cleanup.

**Actual offline validation:**

| Gate | Actual outcome |
|---|---|
| Scoped rustfmt check for the three changed Rust files | Exit 0 |
| `cargo check --lib --locked --offline` | Exit 0; 103 total lib warnings |
| `native_revision` tests against in-memory SSH/SFTP peers | 11 passed, 0 failed, 0 ignored |
| `session::sftp_text_revision::tests` | 13 passed, 0 failed, 0 ignored |
| Existing manager disconnect/reconnect lifecycle regression | 1 passed |
| Existing shared acquisition-gate regression | 1 passed |
| Existing non-demo create/rename/delete/write refusal regression | 1 passed |
| Changed-source and frozen-file hashes before/after validation | Matched |

Total: **27 targeted Rust tests passed**, executed with `--test-threads=1`. Lib-test output contains 29 total warnings; those are raw totals, not counts of newly introduced warnings. The first test compilation found an unsupported direct comparison of `OpenFlags`; it was corrected to compare protocol bits before the successful final run. No full frontend suite or full repository Rust suite is claimed.

The new peer cases exercise actual SSH/SFTP frames without an external server: empty/Unicode/CRLF text, unchanged preview behavior, same-size content conflicts, missing/type/special-mode metadata refusal, drift, wrong IDs/oversized frames/version/close errors, total-deadline progress, held acquisition/read/close, cancelled future cleanup, sibling-channel echo after cancellation, EOF publication in both orders, reconnect cutoffs, held native/client locks, late publication rollback and actual fixture failure cleanup. Intentional body/peer panics are caught by dedicated harness regressions, which require owned server task termination and error propagation.

**Raw evidence and preservation:**
- Final raw evidence prefix: `.agy-worker-state/codex-sftp-native-read-revision-20261106-02.final01` (suffixes: `.fmt.log`, `.check.log`, `.native-read.log`, `.revision-core.log`, `.manager-lifecycle.log`, `.shared-gate.log`, `.write-still-refused.log`, `.verify.log`, `.verification-receipt.json`, `.cleanup-inventory.json`, `.cleanup-receipt.json`). Earlier check/test compile logs and original source backups remain preserved.
- Verification receipt SHA-256: `5E7F5945CC21DE6E522E94EC427EB41240143717493EE37BF374AD691984BE7B`.
- Cleanup receipt SHA-256: `ADFBB9DFDA541388499EEC761DA9DF59AE04326FBB673AB1EDD9C2C21AAEAA09`.
- One dedicated `.cargo-target` was reused across checks. After the last required check, the same PowerShell validation session verified all seven real child process exits and creation identities, current process non-use, exact owned paths, every ancestor and all descendants for links, and a complete inventory before literal bottom-up deletion.
- Removed only `codex-sftp-native-read-revision-20261106-02.cargo-target` and its paired `.fixtures`: **6,537 files, 1,161 directories, 2,273,157,846 bytes (about 2.12 GiB)** of regenerable build/test output. Both roots are absent; zero user-data bytes were deleted. Source, `.git`, dependencies/node_modules, programs/installers/resources, source backups and raw/history evidence remain preserved.

**Practical limits / next work:** This native entry does not yet create an editor ticket, expose a new public IPC command, change the frontend, request approval or enable remote saves. The existing `execute_write_text` refusal and legacy preview implementation remain unchanged. Path/handle metadata checks do not establish a stable remote inode or distributed compare-and-swap. No real SSH/AI service, user configuration/credential store or new trial binary was used. Next bind the returned revision to editor/ticket content ownership and fresh conflict checks, then connect authorized execution to the atomic coordinator and implement UI feedback. Functional development continues before any full-project security scan.

## 2026-11-06 — Complete text drawer and native revision-bound proposals (Codex)

**Job:** `codex-sftp-editor-revision-tickets-20261106-03`.

Implemented:

- Added `read_sftp_editor_text` and `release_sftp_editor_revision` IPC, registered in the native handler. The production read returns exact bounded UTF-8 content (at most 512 KiB), native host/session/generation/path and an opaque original revision. Ordinary String previews and the production write refusal are unchanged.
- Added a **Full text** entry inside the existing preview, keeping the file row actions compact. The drawer shows actual loading/error/retry states and a clear production read-only explanation. It releases its exact lease on close, unmount, owner changes and late reads. It never sends file contents to AI.
- Demo editing uses the existing typed proposal/review flow, guards duplicate preparation, retains the draft on dismissed/failed review, asks before discarding changes, preserves uniform CRLF and bounds UTF-8 bytes. Mixed/special line endings remain read-only. Saved demo contents now remain available for in-memory readback, including rename/delete of modified files; this is not disk persistence.
- `prepare_sftp_write_text` now requires a native-issued original revision for real sessions. It rejects missing, forged, wrong-path, expired/revoked or conflicted originals, performs a fresh read without minting another lease, and rechecks native identity and lease validity before proposal registration. No renderer-supplied original hash or metadata is accepted.
- Text tickets clone native original evidence and bind exact new content/hash/path/session/generation. Releasing the editor lease does not invalidate an already-created ticket. Proposal registration and text-ticket insertion use nonblocking guarded access so a busy ticket store cannot leave an orphan proposal. Existing one-shot consumption and payload rehashing remain intact; production dispatch additionally checks original ownership/expiry and still reaches the unchanged refusal.
- Lease release follows the same native lifecycle lock order as read publication and disconnect/EOF invalidation. A held lifecycle writer causes a bounded error without touching the registry or marking it unavailable. No network waits or blocking ticket/broker locks occur inside the guarded native registration callback.

Final verification (`final03`):

- `npm run check`: 0 errors, 0 warnings.
- Default parallel `npm test -- --reporter=dot`: **45 files / 839 tests passed**, including 21 new editor/client cases. Raw stderr retains existing jsdom canvas/event diagnostic output; the suite exited 0.
- Scoped `rustfmt --check`, `cargo check --lib --locked --offline` passed.
- Rust tests, all offline and serial: 18 native read/editor cases (7 new editor cases), 13 revision-core cases, 1 existing real-write refusal case and 1 IPC registration guard: **33 passed, 0 failed/ignored**. This is targeted validation, not a full Rust repository run.
- Real memory SSH/SFTP peers cover full reads above 8 KB, original-content conflicts, invalid originals, ticket ownership and one-shot consumption, release during a held fresh read, lifecycle lock contention, busy ticket storage, and demo read/save/rename/delete roundtrip. No real SSH/AI service, user configuration or credential store was accessed.
- Intermediate failed compile/type-check attempts and the initial UI scheduling failure remain in raw history. The final run used the same owned cache throughout; no default debug/release target or duplicate cache was added.

Evidence prefix: `.agy-worker-state/codex-sftp-editor-revision-tickets-20261106-03.final03` (`.fmt.log`, `.check.log`, `.native-read-and-editor.log`, `.revision-core.log`, `.write-still-refused.log`, `.ipc-registration.log`, `.frontend-check.log`, `.frontend-all.log`, `.verify.log`, `.verification-receipt.json`, `.cleanup-inventory.json`, `.cleanup-receipt.json`).

- Verification receipt SHA-256: `CD2014487594EA80AF48E9FB6B72180D5C27DC4C586EEC35EC74CEF618465010`.
- Cleanup receipt SHA-256: `8FDBB23479480A903DE4FBD64C301267E5966DF4517062BFE791F87D2D4DC378`.
- All 8 final-run child process handles were verified naturally exited with matching creation identity. A fresh process-use check found no active users. The complete allowlisted path/ancestor/descendant link inventory was saved before literal bottom-up deletion in the same PowerShell session.
- Deleted only this job's `.cargo-target` and `.fixtures`: **6,848 files, 1,221 directories, 2,285,795,519 bytes**. Both roots are absent. Source, `.git`, dependencies, apps/installers/resources, source backups (including `target/_t11_bak`) and all raw/history evidence remain; zero user data was deleted.

Remaining: connect approved real text tickets to the accepted atomic coordinator, revalidate target/conflicts and session identity at the execution boundary, implement clear confirmed/uncertain outcomes and reconnect feedback, then enable real saving and test it against an isolated container before a new trial build. Before activation, include the ticket-expiry/capacity lifecycle with expired upload staging in that integration. Fresh-read metadata checks do not establish a stable inode or atomic compare-and-swap, and no such guarantee is claimed. The new UI has component tests but has not been packaged or exercised in the desktop window in this round. Full-project security scanning remains deferred until functional development is complete.

## 2026-11-06 — Approved revision-bound atomic execution (Codex)

**Job:** `codex-sftp-approved-text-execution-20261106-04`.

The production `SftpWriteText` approval branch now consumes the existing one-shot text ticket, rehashes the exact payload, checks ticket expiry/native original ownership and delegates to `SessionManager::execute_revision_bound_sftp_text_write`. The existing broker/native confirmation flow is unchanged. No raw write command or renderer-supplied original snapshot was added; the legacy generic `SftpManager::execute_write_text` still refuses non-demo writes.

The native facade derives the host/session/endpoint/generation/path from immutable original evidence and preserves one overall operation deadline. Its runtime context checks evidence expiry and live native ownership throughout the operation. The writer verifies the original's complete bounded bytes and metadata twice on its owned channel: before temporary-file creation and immediately before rename. Read-only OPEN, same-handle pre/post FSTAT, bounded chunk reads with explicit EOF, path LSTAT and acknowledged CLOSE are required. Empty/oversized DATA is rejected. A conflict before commit invokes the existing owned-temp cleanup path rather than overwriting the target. SHA/metadata checks are optimistic conflict detection, not a stable-inode or server compare-and-swap guarantee.

Confirmed commit is reported only after the atomic rename acknowledgement. Preflight refusal, precommit failure/temporary-file state, acquisition uncertainty and in-flight/commit uncertainty have distinct messages. Further revision-bound text saves on an uncertain session are refused until reconnection; there is no automatic retry. These native messages are ready for the next UI integration phase, which must also keep a failed/uncertain editor draft visible and prevent an unsafe repeat submission.

Expired upload housekeeping now runs before native lifecycle/registry guards are acquired. It uses nonblocking ticket-map access, preserves active records, checks direct staging ownership/file type, removes expired owned upload copies and retains a failed cleanup record for retry. This prevents 32 expired uploads from permanently occupying text-proposal capacity. New text-ticket timestamps use the real UTC clock consistently with storage expiry; dispatch checks their TTL independently of the original revision's monotonic lifetime.

Verification:

- Scoped formatting of the four changed session/writer files and `cargo check --lib --locked --offline`: passed.
- Runtime/approval tests: **45 passed**, including **14 new cases**. The in-memory fixture now implements read-only OPEN without truncating originals. New cases cover the actual read/prepare/native-confirm/commit/replay route, edits during native confirmation and during temporary writes with unchanged size/mtime, denial before writer dispatch, payload tampering and ticket expiry, acknowledged temporary cleanup, cancellation, rename applied with lost acknowledgement, malformed read replies, original expiry/path mismatch, multi-chunk original reads with empty replacement, expired-upload capacity recovery, failed cleanup retry and active-capacity refusal without orphan proposals.
- Writer regressions: 18; native read/editor regressions: 18; manager acquisition guard: 1; pure revision core: 13; legacy write refusal: 1; IPC registration: 1. Total: **97 distinct targeted Rust tests passed, 0 failed/ignored**, serial and offline. This is not the full Rust suite.
- `npm run check`: **0 errors / 0 warnings**. Default parallel `npm test -- --reporter=dot`: **45 files / 839 tests passed**. Frontend source remains frozen; existing jsdom/event diagnostics remain in raw stderr.
- The protocol adapter, revision registry, SSH transport, broker/capability policy, Cargo versions and frontend stayed byte-identical to this round's pinned baseline. No real SSH/AI service, actual user config/credentials, program window, Docker container or installer was used. The current EXE was not rebuilt.

Raw evidence prefix: `.agy-worker-state/codex-sftp-approved-text-execution-20261106-04.final01` (format/check, runtime-and-approved-save, writer-regression, native-read-and-editor, manager-acquisition-guard, revision-core, write-still-refused, ipc-registration, frontend-check, frontend-all, verify log and verification/cleanup receipts).

Cleanup completed in the same verification session immediately after the final gates: 11 real child handles verified naturally exited with matching creation identity; a fresh process-use check was clear; all exact owned paths, ancestors and descendants were checked for links and a complete inventory was saved before literal bottom-up removal. Deleted only this job's `.cargo-target` and `.fixtures`: **6,865 files, 1,191 directories, 2,286,378,931 bytes**. Both roots are absent. Source, `.git`, dependencies, existing programs/installers/resources, source backups and raw/history evidence remain; zero user data was deleted.

Next: exercise approved atomic saving against an owned local container, then add structured save outcome/reconnect feedback and enable the real-host editor control after that integration passes. Update the read-response/client phase comments alongside that UI change: their `saveSupported=false` gate is intentionally retained, while approved native dispatch is now connected. Test desktop confirmation, cancelled/uncertain draft retention and fresh revision acquisition after a confirmed save before building a new trial program. Full-project security scanning remains deferred until functional development is complete.

## 2026-11-06 — Typed save feedback and retained editor drafts (Codex)

**Job:** `codex-sftp-save-feedback-20261106-05`. **Accepted scope:** offline result-contract and editor recovery integration; live Docker validation is blocked and the real-host UI gate stays closed.

- `DemoApprovalResponse` has optional `sftp_save_result` metadata for native text saves. Nested camel-case fields carry `confirmed`, `conflict`, `refused`, `failed` or `uncertain`, exact owner/path, reread/reconnect requirements and any retained/uncertain temporary path. Ordinary/demo approval serialization remains compatible. Original content, revision tokens and replacement payloads are not included.
- Only a confirmed rename acknowledgement is successful. The client validates metadata and its relationship to the approval result, and the editor checks it against the captured document owner. Missing, malformed, mismatched or RPC-error results keep the draft and require an explicit reread before another save. Uncertain outcomes require a new connection before rereading; no automatic retry, overwrite or remote-temp cleanup was added.
- A confirmed save retains the visible document, releases its old revision lease and requires a fresh read before a later edit can be saved. A failed/conflicting result preserves the current draft and can display the newly read server version alongside it. Rereading does not silently replace a changed draft or change its existing newline convention.
- Host switches/disconnects preserve the mounted editor and its host label. Reconnect handling covers both a changed generation and the actual application's fresh session ID, even if its numeric generation resets or repeats. Only the user's explicit reread adopts the new session's revision token. Late reads release their own old lease; an old save completion remains associated with its captured session. Parent list refresh and release-error feedback also check the completed document owner.
- The review dialog isolates old review reads and visible approval results. Dismissing a review during an executing request does not unlock another save prematurely; completion reaches the captured operation, while actual component disposal suppresses callbacks. Closing/discarding the drawer or whole application is not durable draft storage.
- The renderer now honors the native `saveSupported` flag. The real-host read DTO continues to return `false`; this phase does not enable real-host saving or claim runtime acceptance of a new EXE. The previous writer/protocol/runtime, native confirmation policy and locked dependencies remain unchanged.

Verified evidence:

- `final01`: Rust library check, scoped formatting, 6 new typed-result tests, 45 runtime/approved-save tests, 18 writer tests, 18 native-read/editor tests, 1 manager guard, 13 revision-core tests, 1 legacy refusal and 1 IPC registration test. **103 distinct Rust tests, 0 failed/ignored**, offline and serial; this is not the full Rust suite.
- `final02`: frontend checking **0 errors / 0 warnings**, default parallel frontend tests **46 files / 877 cases passed** (38 new feedback/recovery cases). Related editor/review regression run: **78 cases passed**. Tests exercise all result statuses, bad ownership/envelopes, preserved failed and uncertain drafts, explicit renewal in a new session, old-session completions, late reads, actual parent-panel host/disconnect changes, review dismissal and disposal.
- The overall `final01` receipt is deliberately retained as `FAILED`: frontend source changed while the long native compilation ran. `final02` verifies the SHA-bound native source/raw evidence and rechecks the final stable frontend snapshot; native gates are explicitly labeled as reused same-round evidence. It does not relabel the old failed receipt as a successful whole run.
- Final verification, raw frontend logs, native evidence binding, cleanup inventory and cleanup receipt use `.agy-worker-state/codex-sftp-save-feedback-20261106-05.final02`. Native raw logs remain under `.final01`; precheck logs, including the corrected test-type diagnostic, remain available.

Cleanup: only `.agy-worker-state/codex-sftp-save-feedback-20261106-05.cargo-target` and `.fixtures` were removed, immediately after the last final gate. Both roots are absent. The complete checked inventory records **7,075 files, 1,193 directories and 2,298,867,320 bytes** of regenerable build/test outputs. Final child handles were observed terminal, prior same-round children had recorded natural exits with launch identity, and a fresh process-use check preceded full ancestor/descendant link inventory and literal bottom-up deletion. No user data, source, dependencies, existing programs/installers/resources, backups, historical caches or evidence was deleted.

Docker: `docker desktop stop --timeout 45` returned exit 1 with `context deadline exceeded` and live Desktop/backend processes. A later read-only status still returned `starting`. No force termination, WSL global shutdown, reset, Docker-data deletion or container integration was performed. Evidence: `.docker-normal-stop.json` and `.docker-final-status.log` under this job's state prefix. Await the user's tray-quit result before continuing the already-authorized normal restart.

Next: restore Docker, use only a new owned local fixture with the reusable image, verify read → prepare → native confirmation → atomic save → exact readback and conflict handling, then enable the native real-host capability flag and validate the desktop flow before a new trial build. Full-project security scanning stays deferred until functional development is complete.

## 2026-11-06 — Docker recovery and in-place upgrade (system maintenance)

Jobs: `codex-docker-engine-recovery-20261106-06` and `codex-docker-upgrade-20261106-07`. Normal/tray shutdown left old processes alive. With explicit user authorization, exact path/start-time verified Docker processes were stopped; native CLI and desktop launch both failed at the existing `sailor-ingest.sock` runtime endpoint. No socket file, Docker image, volume or WSL distribution was removed/reset.

With separate upgrade authorization, the official 4.98.0 installer was fetched from Docker's release-linked endpoint (build 245422). Whole-file SHA256 `CD6273D9EAA4F07FA7593FC6813D37E1004381CEBC3F26047A2554FA5DB24388`, Authenticode status Valid, Docker Inc publisher and product version 4.98.0.245422 all matched before execution. Slow downloads were resumed in the same prefix and three verified HTTP 206 ranges. After full package verification and process/path/link checks, the three range chunks (181,593,059 bytes) were removed; the official installer and raw evidence remain.

Before upgrading, both stopped VM disks were opened exclusively, copied offline and verified by destination SHA256 readback, alongside both Docker settings JSON files. The four backups total **21,853,380,563 bytes**, stored under the C: backup root above; both original D: data-disk files remain present with unchanged sizes. These backups are user-data recovery copies, not disposable build output.

The user personally confirmed Windows UAC. The official installer ran in the existing all-users location with no uninstall/reset, backend/data-root override or global WSL command. Installation returned 0 and the installed EXE reports **4.98.0.245422**. The installer log then supplied stronger completion-state evidence: `Enabled Windows features that require computer restart: HypervisorPlatform`. The authoritative phase status is therefore **INSTALLED_REBOOT_REQUIRED_STOPPED**, not an engine-ready result. No Windows restart, Docker launch, container operation or project test was performed after that requirement was detected. Application source and the pinned native/dependency hashes remain unchanged; the prior 877 frontend / 103 targeted Rust results were not rerun.

Authoritative local record: `.agy-worker-state/codex-docker-upgrade-20261106-07.closeout.json`; handoff: the matching `.handoff.json`. Installer request/result, copied raw admin installation log, backup plan/receipt, verified-package and download-range cleanup evidence are preserved under the same job prefix. Next action is the user's manual Windows restart, followed by engine/version and existing-data checks before local container integration.

Primary references consulted: [Docker's socket-failure report and maintainer follow-up](https://github.com/docker/desktop-feedback/issues/460), [official release notes](https://docs.docker.com/desktop/release-notes/), [Windows installation](https://docs.docker.com/desktop/setup/install/windows-install/) and [offline VM backup instructions](https://docs.docker.com/desktop/settings-and-maintenance/backup-and-restore/). No diagnostic bundle or user-data file was uploaded.

## 2026-11-09 — Docker Engine ready and integration preparation (Codex)

**Preparation Job:** `sftp-atomic-docker-integration-preparation-20261109-01`  
**Target Validation Job:** `sftp-atomic-docker-integration-validate-20261109-02`  
**Status:** PREPARED / NOT RUN (Edit-only preparation round; no terminal commands, Cargo, tests, rustfmt, Docker, generated scripts, application launches or cleanup executed; no passes claimed).

### Context & Engine Status
- Docker Desktop was upgraded to 4.98.0 and Windows was rebooted. Codex verified Engine 29.9.2 and the existing pinned image `shellaxon-e2e-sshd:ssh-sftp-integration-20261028-02`, exact ID `sha256:cc90b506049ba3c13c2a5a46c10a314b2d42f92ffb63090f71087ebf321857eb`.
- Verified zero running containers.
- Accepted baseline gates remain: 877 frontend / 103 targeted Rust cases. All existing writer/runtime/native revision code is frozen.
- Real-host read DTO deliberately continues to return `save_supported = false`.

### Integration Test Suite Prepared
Authored five real OpenSSH/SFTP tests in `src-tauri/src/api/docker_atomic_save_tests.rs`, wired via private `#[cfg(test)] mod docker_atomic_save_tests;` in `src-tauri/src/api.rs`:
1. `test_docker_atomic_save_unicode_crlf_and_one_shot_replay_refused`:
   - Acknowledged Unicode+CRLF save through full `read_sftp_editor_text_impl` -> `prepare_sftp_write_text_impl` -> `approve_operation_proposal_impl` path.
   - Asserts native result status `Confirmed`, exact host/session/generation/path, reread token refresh (`token2 != token1`), exact UTF-8 CRLF byte readback over SFTP and remote `cat`, no retained temporary files.
   - Verifies one-shot replay refusal on consumed proposal (`approve_operation_proposal_impl` fails on second call).
2. `test_docker_atomic_save_empty_and_multichunk_512kib_replacement_readback`:
   - Two-phase test exercising both extremes:
     - Phase 1: Replaces baseline with empty file (`""`), confirms commit, verifies remote size is 0 via `stat -c %s`.
     - Phase 2: Replaces empty file with multi-chunk 512 KiB payload (exactly 524,288 bytes / 8192 lines * 64 bytes), confirms commit, verifies complete readback and remote size 524,288.
3. `test_docker_atomic_save_same_size_same_mtime_change_before_prepare_refused`:
   - Reads 17-byte baseline ("Original Content!").
   - Simulates external change before prepare: mutates remote file to 17-byte "Modified Content!" while preserving exact mtime via reference touch.
   - `prepare_sftp_write_text_impl` performs fresh read, detects SHA-256 conflict, and refuses proposal creation.
   - Remote target remains untouched by attempted payload; zero proposals stored in broker.
4. `test_docker_atomic_save_change_after_proposal_before_approval_conflict`:
   - Reads baseline, prepares proposal successfully while file is unchanged.
   - Mutates remote target externally after proposal creation but before approval.
   - `approve_operation_proposal_impl` pre-commit verification detects fingerprint mismatch, returning `success == false`, `SftpTextSaveStatus::Conflict`, `reread_required == true`, and clean temporary file removal.
   - Remote target preserves concurrent external content without accidental overwrite.
5. `test_docker_atomic_save_denied_native_confirmation_original_unchanged`:
   - Prepares proposal, sets `FakeConfirmator::deny_all()`.
   - `approve_operation_proposal_impl` fails closed at native confirmation gate with user-declined message.
   - Remote target remains identical to original baseline; proposal is invalidated; zero temporary files left.

### Safety & Isolation Gating
- All five live tests are explicitly `#[ignore = "Docker-backed integration test requiring running owned container; run via verify runner"]`.
- Fails closed on missing or malformed environment/manifest variables (`SHELLAXON_DOCKER_PORT`, `SHELLAXON_DOCKER_HOST`, `SHELLAXON_DOCKER_FINGERPRINT`, `SHELLAXON_DOCKER_NONCE`, `SHELLAXON_TEST_FIXTURES_DIR`). Missing fixture configuration results in hard test panic, never a passing skip.
- Strictly forbids localhost:22/2222; requires explicit `127.0.0.1` and dynamic ephemeral port.
- Verifies remote marker at `/srv/shellaxon-e2e/<nonce>/fixture.marker` containing the run nonce before performing any remote operation.
- Bounded test execution under `tokio::time::timeout(Duration::from_secs(45))` with guaranteed session teardown in all outcomes.
- Uses `InMemorySecretStore`, `StorageManager` in owned fixture root, and public fixture credentials (`shellaxon` / `shellaxon-e2e`). Never touches real keyring, SSH Agent, keys, AI services, production hosts, or OS confirmation UI.

### Verification Runner Prepared
- Prepared runner at `.agy-orchestration/sftp-atomic-docker-integration-preparation-20261109-01.verify.ps1` for target validation job `sftp-atomic-docker-integration-validate-20261109-02`.
- Verifies physical disk headroom (>= 8.0 GB free on D:) before any action.
- Reuses reviewed guard and cleanup functions from `.agy-orchestration/sftp-native-editor-revision-core-20261106-02.verify.ps1` (exact SHA256 `E5159407C31377CE5BCD061146A206DD48E5E7A5201FF9876D21CC02B4C0638C`) via named AST extraction.
- Pinned image `--pull=never`, 1 uniquely named/labeled container, 2 uniquely named/labeled volumes, no host bind mounts, dynamic port publishing on `127.0.0.1::22`.
- Inspects container ID, image, labels, mounts, and loopback dynamic port; extracts public host-key fingerprint; creates owned remote scope `/srv/shellaxon-e2e/<nonce>` and seeds marker and sample files.
- Dedicated target directory `.agy-worker-state/sftp-atomic-docker-integration-validate-20261109-02.cargo-target` and `.fixtures` with locked/offline Cargo.
- Full container and volume teardown in `finally` block with image preservation; guarded cleanup of regenerable build cache and fixtures on pass.

## 2026-11-09 — Focused repair of integration preparation (Codex)

**Repair Job:** `sftp-atomic-docker-integration-preparation-repair-20261109-03`  
**Parent Preparation Job:** `sftp-atomic-docker-integration-preparation-20261109-01`  
**Target Validation Job:** `sftp-atomic-docker-integration-validate-20261109-02`  
**Status:** PREPARED / NOT RUN (Focused first repair round; edit-only; no terminal commands, Cargo, tests, rustfmt, Docker, generated scripts, application launches or cleanup executed; no passes claimed).

### Findings Resolved (R1–R8)

1. **R1: Frozen Baseline Hashes Corrected**:
   - Runner `.agy-orchestration/sftp-atomic-docker-integration-preparation-20261109-01.verify.ps1` previously pinned stale hashes for `writer.rs`, `sftp.rs`, and `session/mod.rs`.
   - Updated to exact observed baseline hashes from preflight:
     - `writer.rs`: `988C6573DE5C62EC4A8528A053C280E912382226ABFC15AE8E7A388FB447BAAA`
     - `sftp.rs`: `DADB8D95026D66961AE51A879149EE996DEE7432DF57596D1EB1208174F3FE35`
     - `session/mod.rs`: `35D06B987694BF4C821577F064B92F34878E9D81313C9AF876EDA32B53A5BBFB`
   - Verified that all frozen files are checked before target/fixture directory creation.

2. **R2: Real Writer Temporary Filename and Conflict Assertions**:
   - In `src-tauri/src/api/docker_atomic_save_tests.rs`, replaced inaccurate `.testN...` prefix checks with actual `.shellaxon-text-` writer temporary file pattern (per `writer.rs:1459`).
   - Added assertions for exact saved bytes and retained mode/uid/gid across save operations.
   - Observed equality of size and mtime before and after external mutation in test 3 (`test_docker_atomic_save_same_size_same_mtime_change_before_prepare_refused`).
   - Asserted exact conflict error reason: `文件在读取后发生变化，请重新打开：Remote content SHA-256 hash changed ...` (per `manager.rs:315` and `sftp_text_revision.rs:154`), removing loose alternative patterns.

3. **R3: Bounded Lifecycle and Guaranteed Observed Teardown**:
   - Introduced `SessionTracker` to track authenticated session handles immediately upon connection acquisition.
   - Bounded setup and test execution under a single timeout (`Duration::from_secs(45)`) wrapped in `catch_unwind`.
   - Guaranteed observed session teardown on all execution paths (success, timeout, panic) via `close_session_impl(&state, &session_id)`.
   - Asserts `report.closed == true` and verifies absence from `SessionManager`; teardown failures/timeouts are propagated rather than discarded.
   - Scoped broker `MutexGuard` away from remote awaits in test 5 to prevent lock retention across async suspension points.

4. **R4: Small Owned Fixture Manifest Contract**:
   - Runner produces private fixture manifest (`docker-fixture-manifest.json`) inside dedicated fixtures root before test execution.
   - Manifest binds exact target job `sftp-atomic-docker-integration-validate-20261109-02`, canonical fixture root, container ID, image, image ID, job/nonce labels, loopback 127.0.0.1, dynamic port, and host-key fingerprint.
   - Module strictly validates manifest fields, refusing metacharacters, quotes, whitespace, and directory traversals in nonce; requires exact marker content match (`shellaxon-fixture-nonce:<nonce>`) after line-ending trim.
   - Fixed public credentials (`shellaxon` / `shellaxon-e2e`) enforced; arbitrary credential environment variables rejected.

5. **R5: Docker Runner Inspection and Teardown Hardening**:
   - Enforced pinned image ID verification with `--pull=never`.
   - Inspected container mounts to verify exact Name, Destination (`/etc/ssh/keys`, `/srv/shellaxon-e2e`), Type (`volume`), and RW (`true`).
   - Bound teardown actions to immutable container ID (`$cid`), verifying Id/image/job+nonce/mounts before stopping and removal.
   - Captured container logs to `$prefix.container.log` prior to container teardown.
   - Enforced verification of container removal before attempting volume deletion; volume inspect validates labels before removal; cleanup errors are not swallowed.

6. **R6: Structured Preflight, Disk Headroom, and Finalization Outcomes**:
   - Structured static checks (physical headroom >= 8.0 GB on D:, reference runner AST check, path containment, collision checks, frozen source hashes) strictly before target/fixture directory creation.
   - Dedicated target `.agy-worker-state/sftp-atomic-docker-integration-validate-20261109-02.cargo-target` and `.fixtures` with internal `TEMP`/`TMP`.
   - Differentiated validation status and cleanup status in receipt; receipt written only after cleanup status is determined; nonzero exit on cleanup refusal or failure.

7. **R7: AST Extraction & Conservative Retain Contract**:
   - Named AST extraction of reviewed safety/cleanup functions from `.agy-orchestration/sftp-native-editor-revision-core-20261106-02.verify.ps1` (exact SHA-256: `E5159407C31377CE5BCD061146A206DD48E5E7A5201FF9876D21CC02B4C0638C`).
   - Retained process tracking contract with real Process objects and FILETIME validation.
   - Reports conservative `RETAINED_BLOCKED` without inventing exit records if no child process was started.

8. **R8: Gate Validation & Formatting**:
   - Test gate requires all five exact unique test names, verifying 5 passed, 0 failed, 0 ignored, with raw stdout/stderr logged.
   - TCP readiness loop disposes both `TcpClient` and `AsyncWaitHandle` on all paths (success, timeout, exception).
   - Module `src-tauri/src/api/docker_atomic_save_tests.rs` formatted to comply with rustfmt 2021 conventions.
   - Original `src-tauri/src/api.rs` prefix (lines 1-15438) remains byte-identical.

## 2026-11-09: Disposable OpenSSH Fixture Image Rebuild & Pin Update (`sftp-atomic-docker-fixture-rebuild-20261109-08`)

1. **Missing Historical Fixture & Rebuild Justification**:
   - The previously pinned local Docker image `shellaxon-e2e-sshd:ssh-sftp-integration-20261028-02` (`sha256:cc90b506049ba3c13c2a5a46c10a314b2d42f92ffb63090f71087ebf321857eb`) was genuinely absent from the local Docker Desktop Linux Engine image store, causing `--pull=never` preflight gates to fail cleanly during prior runs.
   - User authorized AGY job `sftp-atomic-docker-fixture-rebuild-20261109-08` to rebuild the reusable OpenSSH fixture image from unchanged project sources.

2. **Image Rebuild Execution & Provenance**:
   - Built from frozen `tests/e2e/sshd/Dockerfile` (SHA-256 `957EF31136C7C2B7D653090492834F047B55FC54909495D8525AD49BBB274703`) and `tests/e2e/sshd/entrypoint.sh` (SHA-256 `B2FB3120E008DE56F03B3F72A11F51D5541540912C9E8CD4306D23CF12929D93`).
   - Executed via isolated owned BuildKit container builder `sa-atomic-1109-08-a1ed2acfed7b` using Docker endpoint `npipe:////./pipe/dockerDesktopLinuxEngine` with minimal isolated `DOCKER_CONFIG` (`auths: {}`) and `BUILDX_CONFIG`.
   - Resulting reusable fixture image loaded into local engine:
     - Tag: `shellaxon-e2e-sshd:sftp-atomic-20261109-08`
     - Exact Image ID: `sha256:ca08efa03bc372433437d7a7c3b11ac6d61aaba53fb482eea76afdd0e3be7427`
     - Content Size: `540,691,654` bytes.

3. **Owned Builder Teardown & Guarded Cleanup**:
   - Builder container `c988d37490098fbab4b82e9d704309edfbf5ca5f7ba620041c1936ec035ea1b2` and state volume `buildx_buildkit_sa-atomic-1109-08-a1ed2acfed7b0_state` were cleanly removed and proven absent via typed Docker inspections.
   - Guarded cleanup reclaimed the temporary fixture directory `.agy-worker-state/sftp-atomic-docker-fixture-rebuild-20261109-08.fixtures` (5 files, 8 directories, 102 bytes) with zero user data or source code touched.
   - All 13 tracked child processes naturally exited with verified creation identities.

4. **Pin Updates & Runner Preparation**:
   - Updated `EXPECTED_IMAGE` and `EXPECTED_IMAGE_ID` constants in `src-tauri/src/api/docker_atomic_save_tests.rs` to point to the newly built image tag and ID. No other logic or byte changes were introduced.
   - Created image-pinned verification runner copy [`.agy-orchestration/sftp-atomic-docker-fixture-rebuild-20261109-08.verify.ps1`](file:///D:/irain/shell_axon/.agy-orchestration/sftp-atomic-docker-fixture-rebuild-20261109-08.verify.ps1) with matching `$pinnedImage` and `$pinnedImageId` values, keeping all other bytes/logic intact from SHA-256 `6E84B86F5BF69312AF64C11EEF1C089075FB8DF1726899EB9D698FB8B8ECAA8D`.

5. **Current Status - Five Tests NOT RUN Pending Review**:
   - The five live Docker-backed SFTP integration tests have **NOT** been run in this phase.
   - No Cargo compilation, tests, or application launches were executed.
   - Ready for Codex independent review prior to the authorized execution phase (`sftp-atomic-docker-integration-rerun-20261109-09`).

## 2026-11-09: Native SFTP Subsystem Confirmation Interleaving Repair (`sftp-subsystem-ack-repair-20261109-12`)

1. **Root Cause Analysis & Protocol Contract**:
   - Both the native revision reader (`src-tauri/src/session/sftp.rs`) and atomic acquisition Stage 4 (`src-tauri/src/session/sftp_atomic_runtime.rs`) previously expected `ChannelMsg::Success` as the single immediate channel message after `request_subsystem(true, "sftp")`.
   - The previous failing integration run did not log the actual incoming `ChannelMsg`. The identification of interleaved `SSH_MSG_CHANNEL_WINDOW_ADJUST` messages (RFC 4254 sec 5.2 flow control sent by OpenSSH on session FD activation prior to subsystem confirmation) was established via OpenSSH and protocol source analysis rather than captured packet logs.
   - Refactored both confirmation receive loops to wait under the original absolute deadline budget, ignoring legitimate `ChannelMsg::WindowAdjusted` control messages without resetting the deadline or treating non-ACK messages as confirmation.
   - Replaced untrusted `{other:?}` debug logging with safe category diagnostics (`atomic_channel_msg_category` / `revision_channel_msg_category`).

2. **Scoped Test Coverage & Verification Runner**:
   - Added focused regression tests in `sftp.rs` and `sftp_atomic_runtime.rs` exercising:
     - Single and multiple `WindowAdjusted` message sequences followed by `Success`.
     - `WindowAdjusted` followed by explicit refusal (`Failure`), channel `Close`, or unexpected early `Data`.
     - Subsystem no-ACK timeout retaining the original deadline budget.
     - Liveness cancellation invalidation during wait.
     - Safe category diagnostics reporting on unexpected messages (`ExitStatus`).
     - Existing absolute read deadline test (`test_native_revision_total_deadline_across_requests`).
     - (No new tests were added for EOF, None, ExtendedData, or repeated WindowAdjusted timeout loops, and no such coverage is claimed).
   - Updated dedicated fixture coordinates in `src-tauri/src/api/docker_atomic_save_tests.rs` to bind job `sftp-subsystem-ack-repair-20261109-12`.
   - Created authoritative verification runner `.agy-orchestration/sftp-subsystem-ack-repair-20261109-12.verify.ps1` with dedicated Cargo target and fixtures, local Docker pipe binding, offline subsystem gates, and live Docker integration test gate.

3. **Verification History and Guarded Cleanup Results**:
   - Gate attempts `gate01` (non-exhaustive `ChannelMsg` match compile failure) and `gate02` (test filter selected zero tests) were retained in raw historical evidence under `.agy-worker-state/sftp-subsystem-ack-repair-20261109-12.gate01.*` and `.gate02.*`.
   - Verification runner attempt `gate03` executed and passed all 26 targeted tests:
     - Gate 1 `offline-subsystem`: 20 passed, 0 failed, 0 ignored.
     - Gate 2 `offline-read-deadline`: 1 passed, 0 failed, 0 ignored.
     - Gate 3 `docker-atomic-save`: all 5 real Docker integration tests passed (5 passed, 0 failed, 0 ignored).
     - Total Rust tests verified: 26 passed, 0 failed, 0 ignored.
   - Container `358432315d164c5dcd7593b7a31d1b4bf399f3480f0c9953e44628e68b782bd8` and both owned volumes (`shellaxon-hostkeys-20261109-12-run-d79a3fa2ed34`, `shellaxon-files-20261109-12-run-d79a3fa2ed34`) were verified stopped, removed, and absent.
   - Dedicated Cargo target and fixtures were reclaimed in gate03 via Guarded Cleanup (4,533 files, 802 directories, 1,956,339,158 bytes reclaimed); all raw logs and receipts remain preserved under `.agy-worker-state/sftp-subsystem-ack-repair-20261109-12.gate03.*`.
   - In this closeout phase, actual final cleanup has already been verified; no new build, cleanup, or test execution occurred. The runnable trial binary and real-host save capability gate (`save_supported = false`) remain unchanged.

4. **Closeout Reference Correction & Whitespace Evidence Reuse**:
   - Reusable reference update: Applied canonical `rustfmt` whitespace formatting to `src-tauri/src/session/sftp.rs`, `src-tauri/src/session/sftp_atomic_runtime.rs`, and `src-tauri/src/api/docker_atomic_save_tests.rs`. Updated `$postEditExpected` pins in `.agy-orchestration/sftp-subsystem-ack-repair-20261109-12.verify.ps1` to the canonical SHA256 map for format-only evidence reuse.
   - Corrected container absence query in `verify.ps1`: restored query to `@('ps', '-a', '--no-trunc', '--filter', "id=$containerId", '--format', '{{.ID}}')` (fixing erroneous regex `id=^${containerId}$` since Docker ID filters use prefix matching) and restored stop timeout to `10` seconds from the reviewed base. This runner serves as a reusable corrected reference without newly executed verification.

---

## Historical Phase Closeout — `sftp-real-text-save-enable-20261109-14`

**Job ID:** `sftp-real-text-save-enable-20261109-14`  
**Phase:** `SFTP_REAL_TEXT_SAVE_ENABLE`  
**Date:** 2026-11-09  
**Status:** VERIFIED PASSED  

### Summary of Changes
1. **API Capability Flag (`src-tauri/src/api.rs`)**:
   - In `read_sftp_editor_text_impl`, set `save_supported: true` upon successful native revision read of a real connected host session, updating the nearby phase comment.
   - All session, generation, remote path canonicalization, and token validations preserved.
2. **Native Revision Capability Assertion (`src-tauri/src/session/sftp.rs`)**:
   - Updated assertion in `test_editor_revision_full_read_dto_and_owned_release` to `assert!(!doc.is_demo && doc.save_supported)` reflecting the enabled native save capability while preserving all byte, session, and lease lifecycle checks.
3. **Docker Integration Coordinates and Assertion (`src-tauri/src/api/docker_atomic_save_tests.rs`)**:
   - Updated `EXPECTED_TARGET_JOB` and `EXPECTED_CANONICAL_FIXTURES_PREFIX` to `sftp-real-text-save-enable-20261109-14`.
   - Updated assertion in `test_docker_atomic_save_unicode_crlf_and_one_shot_replay_refused` to assert `read1.save_supported == true`.
   - Preserved all five test bodies, conflict/denial/replay assertions, image pin, and fixture isolation.
4. **Client Mapping Comment (`src/services/tauriClient.ts`)**:
   - Replaced stale comment above `saveSupported: d.saveSupported`. Kept all validation, IPC, and mapping logic unchanged.
5. **Frontend Test Suite (`src/__tests__/sftpTextEditor.test.ts`)**:
   - Retained the false-capability test as read-only fallback (`reads over 8 KB without truncation and falls back to read-only when save is unsupported`).
   - Added minimal mounted-component coverage for:
     - `allows editing and dispatches review proposal when native save is supported`: verifies that `saveSupported=true` enables editing, editing and clicking `审查并保存` prepares the revision token and dispatches to `onReview` without executing approval.
     - `retains draft and shows error without review or approval when real prepare refuses`: verifies prepare refusal retains the draft, presents the error alert, and dispatches neither review nor approval (new prepare-refusal unit example now tests actual known content-hash conflict, not server negotiation).
6. **Enforced System Invariants**:
   - Renderer still honors a false capability response as read-only; current native real read sets true on successful revision read, not a server-extension probe; existing native save path refuses unsupported extensions and preserves draft via existing feedback.
   - Mixed newline rejection (`\r` without `\n`) and UTF-8 512 KiB byte limit enforcement.
   - Draft retention across uncertainty, conflict, and reconnection.

### Verification Execution and Cleanup Receipts
Verification run `pwsh -NoProfile -File .agy-orchestration/sftp-real-text-save-enable-20261109-14.verify.ps1 -Attempt final01`:
- **Gate 1 (`frontend-check`)**: `node.exe ./node_modules/svelte-check/bin/svelte-check` exited 0 (0 errors, 0 warnings).
- **Gate 2 (`frontend-vitest`)**: `vitest.mjs run src/__tests__/sftpTextEditor.test.ts src/__tests__/sftpSaveFeedback.test.ts` exited 0. Verified 61 passed tests (23 in `sftpTextEditor.test.ts`, 38 in `sftpSaveFeedback.test.ts`, 0 failed, 0 pending, 0 todo). All required test titles verified present.
- **Gate 3 (`offline-subsystem`)**: 20 passed, 0 failed, 0 ignored.
- **Gate 4 (`offline-read-deadline`)**: 1 passed, 0 failed, 0 ignored (`test_native_revision_total_deadline_across_requests`).
- **Gate 5 (`offline-read-capability`)**: 1 passed, 0 failed, 0 ignored (`test_editor_revision_full_read_dto_and_owned_release`).
- **Gate 6 (`docker-atomic-save`)**: 5 passed, 0 failed, 0 ignored (live OpenSSH container `shellaxon-validate-20261109-14-run-c5ba852436bc`, container ID `4519d22b883a899916ce443136d55e69ac878eae46f15ebfad1b0238e76121b0`, image `shellaxon-e2e-sshd:sftp-atomic-20261109-08`).
- **Total Rust Tests**: 27 passed (22 offline + 5 live Docker integration).
- **Teardown & Cleanup**: Container stopped and removed (verified absent via `docker ps -a --no-trunc --filter id=4519d22b883a899916ce443136d55e69ac878eae46f15ebfad1b0238e76121b0`). Both owned volumes (`shellaxon-hostkeys-20261109-14-run-c5ba852436bc`, `shellaxon-files-20261109-14-run-c5ba852436bc`) removed (0 retained). Reusable image preserved. Guarded cleanup deleted 4,533 files and 804 directories; reclaimed 1,956,341,227 bytes regenerable cache; 0 user bytes touched; 0 retained paths.
- **Durable evidence**:
  - Verification receipt: `.agy-worker-state/sftp-real-text-save-enable-20261109-14.final01.verification-receipt.json`
  - Cleanup receipt: `.agy-worker-state/sftp-real-text-save-enable-20261109-14.final01.cleanup-receipt.json`
  - Cleanup inventory: `.agy-worker-state/sftp-real-text-save-enable-20261109-14.final01.cleanup-inventory.json`
  - Verification log: `.agy-worker-state/sftp-real-text-save-enable-20261109-14.final01.verify.log`

**Closeout notes**:
- This closes assertion/documentation issues while reusing hash-unchanged Rust 27-case evidence; independent Codex svelte-check completed with 0 errors/0 warnings and all 61 targeted frontend cases passed (23 editor, 38 feedback), recorded in `.agy-worker-state/sftp-real-text-save-review-closeout-retry-20261109-16.codex.frontend-verification.json`.





