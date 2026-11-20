# Port Forward Persistence Progress

> 当前结论（2026-11-17）：端口转发配置持久化已通过 Codex 独立源码与离线验收。前端 996 项、原生 27 项通过；本阶段未重新打包或进行窗口验收。实际证据和清理结果见本文末。

## 1. User Goal
Provide durable persistence for user-defined local port forwarding configurations and port reservations across application restarts. Configurations remain intact when restarting the desktop client or reconnecting to hosts, while ensuring no live sockets or stale sessions outlive their authorized context. Activation of forwarding rules and tunnels requires explicit USER action after application restart or host reconnection; there is NEVER automatic start on reconnection or restart.

## 2. Store Core Contract (Slice 1)
Implemented in [`src-tauri/src/session/port_forward_store.rs`](file:///D:/irain/shell_axon/src-tauri/src/session/port_forward_store.rs):
* **Storage Invariant**: Configuration-only persistence in `port_forwards.json` under an explicitly injected `StorageManager` root. Passing `None` enables deliberate in-memory mode (never falls back to system APPDATA/home).
* **Static Configuration Only**: Persists `id`, `owner`, `forward_type`, `local_port`, `remote_target`, and `description`. Runtime fields (`session_id`, `session_generation`, `is_tunnel`, sockets, stats/counters, credentials) are strictly excluded.
* **Explicit Ownership & Strict Schema**: Serde-tagged `PortForwardOwner` (`Host { host_id }` vs `Reservation`). Missing/null owner, unknown variants, unknown fields (such as extra `host_id` fields on `Reservation`), or whitespace/control host IDs error immediately. Existing rule IDs cannot silently change owners.
* **Validation-Only Template (CORE01)**: Private static validation helper (`to_validation_template`) returns `ForwardStatus::Paused` with empty session ID, zero generation counter, and zeroed statistics. No public runtime shortcut is exposed.
* **Clean-Path Validation & Absence Invariants (CORE02)**: Root ancestors and target paths are validated to reject symbolic links, Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT` 0x400), and non-directory roots. Absence decisions rely strictly on `fs::symlink_metadata` returning `ErrorKind::NotFound` (dangling links are not treated as absent; other errors propagate). Newly created storage roots are rechecked before creating sibling temporary files. Temporary file inspection and cleanup errors propagate truthfully.
* **Candidate-First Atomic Persistence & Deterministic Failure Seam (CORE03)**: Candidate rules are written to an unpredictable sibling temporary file (`.port_forwards-<uuid>.tmp`), synced to disk, and replaced via `fs::rename` without pre-deleting acknowledged target data. Test fixture setup requires an explicit, valid, absolute `SHELLAXON_TEST_FIXTURES_DIR` without fallbacks. A per-store `#[cfg(test)]` temporary basename override provides portable, deterministic filesystem collision testing without permission escalation or `chmod(0555)`, proving pre-existing collisions are not deleted. Windows real target-sharing-lock rename failure tests remain intact.
* **Corruption, Newer Schema & Oversized Preservation (CORE04)**: Corrupt payloads, newer schema versions, and oversized files are preserved untouched on disk without generating `.corrupted.bak` or migrating to empty. Unit tests verify exact file bytes and full confirmed snapshots across failure branches, and confirm mutations remain blocked until successful explicit `reload`.

## 3. Repair Items Addressed (Native Core Repair 05)
* **CORE01**: Made `to_rule_template` a private `to_validation_template` helper returning `ForwardStatus::Paused`, zeroed generation and counters, empty session ID, and no automatic start semantics. Added unit test `test_safe_validation_template_status_and_counters`.
* **CORE02**: Replaced `exists()`-based absence decisions with `symlink_metadata` checking only `ErrorKind::NotFound`. Added shared `validate_path_ancestors` and `is_reparse_point_or_symlink` checks rejecting symlinks and Windows reparse points (0x400). Added root recheck after `create_dir_all`. Handled temporary file cleanup truthfully. Added non-directory root and non-regular target test cases.
* **CORE03**: Made `test_fixture_dir` require an explicit, valid, absolute `SHELLAXON_TEST_FIXTURES_DIR` with no fallbacks. Replaced Unix `chmod(0555)` test with a deterministic portable colliding temp file test using a small `#[cfg(test)]` basename override seam. Preserved the Windows rename lock test.
* **CORE04**: Strengthened newer-schema, oversized-file, and I/O failure tests to verify exact bytes, full confirmed snapshot equality, mutation blocking, and recovery. Added strict rejection of unknown fields on `Reservation` (including extra `host_id`).
* **CORE05**: Recorded previous formatting check findings (`port-forward-persistence-native-core-20261117-04.codex-format.log`, SHA256 `6BB04C6699818A5BC24429E023A00B17B1F3BDFEF94C2E3119BCE9885BF92124`, exit code 1). The worker did not execute rustfmt, and the external check after repair 05 still failed. Codex mechanically applied rustfmt after closeout 06 and then observed a successful check; both raw logs are preserved. Updated progress documentation to state explicit user start requirement.

## 4. Test Closeout & Reparse Fixture Contract (Closeout 06 Retry)
* **Preserved Previous Run Status**: The previous AGY terminal run for `port-forward-persistence-native-core-repair-20261117-05` resulted in `ERROR` due to Gemini server capacity 503 (`UNAVAILABLE (code 503): No capacity available for model gemini-3.8-flash-high on the server`), wrapper exit code 4 (one task attempt). It was NOT due to quota exhaustion (~93.95% quota remained). Previous core edits were preserved and independently reviewed; that run was NOT labeled successful, and the core remains unwired and uncompiled.
* **Limited Test Correction**:
  * In `test_fixture_dir`, added explicit `validate_path_ancestors(&base)` before checking `base.is_dir()` and before creating subdirectories, failing immediately on dirty ancestors or reparse points without following them first. Rechecks the created child path with `validate_path_ancestors(&path)`.
  * In `test_symlink_rejection`, completely replaced conditional in-test link creation, silent skipping, and subprocess escalation with a required, externally-prepared reparse fixture.
* **Required Reparse Fixture Environment Paths**:
  * `SHELLAXON_TEST_FIXTURES_DIR`: Absolute path to owned test fixtures base directory.
  * `SHELLAXON_PF_REPARSE_ROOT`: Absolute path to the owned reparse point (Windows directory junction or Unix directory symlink).
  * `SHELLAXON_PF_REPARSE_TARGET`: Absolute path to the distinct owned target directory containing a valid synthetic `port_forwards.json`.
  * Requirements: All paths must be non-empty, absolute, and free of `..` segments; `reparse_root` and `reparse_target` must be distinct owned descendants of `fixture_root`.
* **Outer-Only Setup and Unlink Lifecycle**:
  * The outer test runner (Codex) owns setup of the directory junction/symlink and synthetic `port_forwards.json`, and owns non-recursive unlinking after test processes terminate before ordinary tree cleanup.
  * The unit test validates clean ancestors of fixture root, target, and link parent (deliberately bypassing clean-ancestor check on `reparse_root` itself, which is the link under test).
  * Verifies `symlink_metadata` proves an actual reparse point/symlink, directory target, and `canonicalize(reparse_root) == canonicalize(reparse_target)`.
  * Verifies `PortForwardStore` rejects the link (snapshot not ready, `load_error` recorded, `reload` fails, `upsert` fails, definitions empty, and target bytes untouched).
  * The test never creates, escalates privileges, cleans up, or unlinks fixtures. Missing or invalid fixtures fail explicitly with setup errors instead of skipping.

## 5. Native Saved-Forward API & Coordination Layer (Slice 2)
Implemented in [`src-tauri/src/api/port_forward_persistence.rs`](file:///D:/irain/shell_axon/src-tauri/src/api/port_forward_persistence.rs), wired through [`src-tauri/src/api.rs`](file:///D:/irain/shell_axon/src-tauri/src/api.rs) and registered in [`src-tauri/src/lib.rs`](file:///D:/irain/shell_axon/src-tauri/src/lib.rs):

### 5.1 AppState & Gate Architecture
* **Durable Store Field**: `AppState` holds `saved_port_forwards: Mutex<PortForwardStore>` initialized from the same injected `StorageManager` root. Constructor only loads configuration; NEVER binds sockets, auto-starts listeners, connects SSH, or resolves credentials.
* **Forwarding Operation Gate**: Added `port_forward_operation_gate: tokio::sync::Mutex<()>`. All saved forward mutations (`reload_saved_port_forwards`, `save_port_forward_definition`, `start_saved_port_forward`, `stop_saved_port_forward`, `delete_saved_port_forward`), read snapshots (`list_saved_port_forwards`), and legacy transient forward mutations (`start_port_forward`, `pause_port_forward`, `delete_port_forward`) share this asynchronous gate.
* **Lock Safety**: The operation gate is purely asynchronous; synchronous `std::sync::MutexGuard` locks (`hosts`, `hosts_being_deleted`, `saved_port_forwards`) are strictly short-lived and NEVER held across `.await` points. `build_saved_snapshot` is a private synchronous helper used only when caller already holds the operation gate; reload already holds it, so no re-lock.

### 5.2 Registered Tauri IPC Commands & Exact Shapes
1. **`list_saved_port_forwards`** (async):
   * Signature: `() -> Result<SavedPortForwardsSnapshot, String>`
   * Acquires `port_forward_operation_gate` before taking the snapshot, preventing partial snapshot states or old-definition/new-runtime mixtures during concurrent saves or starts.
   * Snapshot DTO:
     ```json
     {
       "rules": [
         {
           "definition": {
             "id": "pf-...",
             "owner": { "kind": "host", "host_id": "..." },
             "forward_type": "local",
             "local_port": 8080,
             "remote_target": "127.0.0.1:80",
             "description": "..."
           },
           "runtime": null,
           "owner_available": true,
           "host_name": "Host-Name"
         }
       ],
       "is_ready": true,
       "load_error": null,
       "last_updated_at_utc": 1700000000
     }
     ```
   * Runtime is an actual matching ID row from `SessionManager::list_port_forwards()`, never a synthetic rule.
   * `owner_available` truthfully reflects host existence, non-demo status, SSH protocol, and absence of pending deletion. Reservations report `owner_available = true` and `host_name = None`.
2. **`reload_saved_port_forwards`** (async):
   * Signature: `() -> Result<SavedPortForwardsSnapshot, String>`
   * Refuses reload with error if ANY runtime rule currently exists (`list_port_forwards().is_empty()` check), preventing identity reassignment while listeners run.
   * On failure, retains confirmed snapshot, records `load_error`, and returns error without turning failure into success.
3. **`save_port_forward_definition`** (async):
   * Signature: `(definition: PersistedPortForward) -> Result<PersistedPortForward, String>`
   * If `id` is empty, assigns native UUID (`pf-<uuid>`).
   * Blocks mutations if store `is_ready == false`.
   * Rejects save/update while that ID has any runtime entry (users stop it first).
   * Validates host owner under `hosts_being_deleted` -> `hosts` lock order, rejecting missing, demo, or non-SSH owners.
   * Commit boundary: For Host owners, `hosts_being_deleted` -> `hosts` validity guards are held THROUGH the actual `store.upsert`, with store lock acquired last. Reservation rules require no host guards.
4. **`start_saved_port_forward`** (async):
   * Signature: `(req: StartSavedPortForwardRequest) -> Result<PortForwardRule, String>`
   * Request DTO: `StartSavedPortForwardRequest { rule_id: String, session_id: Option<String>, session_generation: Option<u64> }` with strict `#[serde(deny_unknown_fields)]`.
   * **Host-Bound Start**: Requires valid `session_id` and non-zero `session_generation`. Resolves SSH handle asynchronously BEFORE acquiring host guards. Under `hosts_being_deleted` -> `hosts` locks, validates non-demo SSH host, derives authoritative endpoint, and calls `SessionManager::start_port_forward_for_verified_host` INSIDE host guards. Synchronously publishes under session/generation locks. Never falls back to reservation.
   * **Reservation Start**: Requires BOTH `session_id` and `session_generation` to be `None`. Constructs paused zero-counter rule from saved definition and starts reservation with no SSH handle.
5. **`stop_saved_port_forward`** (async):
   * Signature: `(rule_id: String) -> Result<bool, String>`
   * Stops/removes only the live runtime entry; retains persisted definition in store.
   * Remains available for an already confirmed rule even when storage has `load_error`.
   * Idempotent: returns `Ok(false)` truthfully if runtime entry is already absent.
6. **`delete_saved_port_forward`** (async):
   * Signature: `(rule_id: String) -> Result<bool, String>`
   * Confirms saved membership, stops runtime listener with `?` (propagating runtime deletion errors while `Ok(false)` continues), then calls durable `store.remove` (which enforces readiness).
   * On disk persistence failure, propagates actual error and retains definition in store (listener remains stopped).
   * Orphan definitions (whose host was deleted) can still be stopped or deleted.

### 5.3 Legacy Transient Interoperability
* Legacy commands (`start_port_forward`, `pause_port_forward`, `delete_port_forward`) share `port_forward_operation_gate`.
* Each transient helper checks confirmed store and REJECTS any rule ID present in saved store, preventing legacy overwrite or deletion of managed persistent rules.
* New saved IDs cannot claim an active transient runtime ID.
* Existing `list_port_forwards` remains transient runtime listing; no regression to existing PF08/PF09 logic.

### 5.4 Offline Integration Test Suite (Implemented Source, Tests Not Run)
Implemented in `src-tauri/src/api/port_forward_persistence.rs` under `#[cfg(test)] mod tests`:
* `test_saved_and_reservation_roundtrip_and_recreated_app_state`: Saved Host and Reservation rules persist across AppState teardown and recreation, recreating zero sessions, zero listeners, and leaving ports bindable.
* `test_reservation_start_stop_and_restart_does_not_autostart`: Explicit start activates reservation, stop releases socket, and client restart creates no auto-started listeners; contains assertions for socket release with bounded polling, pending execution.
* `test_reservation_start_rejects_supplied_session_context`: Explicit refusal when session context is passed to a reservation.
* `test_missing_and_invalid_owner_and_host_session_refusal`: Missing host, demo host, and RDP host save refusal; wrong/missing/zero generation refusal without binding.
* `test_id_collision_and_managed_id_rejection`: Transient ID collision rejected during save; saved rule ID rejected by legacy commands.
* `test_corrupt_store_blocks_mutations_and_retains_confirmed_snapshot`: Corrupt file on disk blocks mutations/start, retains confirmed definitions, allows explicit stop, and recovers on reload using valid `forward_type: "local"` snake_case data.
* `test_real_filesystem_collision_and_delete_failure`: Collision temp file triggers real exclusive-create save failure for a valid new rule; asserts acknowledged config bytes, full confirmed store snapshot equality before and after save failure and delete failure, and collision bytes unchanged after save failure AND delete failure; confirms delete failure stops runtime before remove, contains assertions for port release with bounded polling, pending execution, and override reset succeeds without in-test file deletion. Does not compare complete API runtime snapshot after delete (listener intentionally stopped).
* `test_positive_host_path_with_real_ssh_session`: Real in-process SSH session via `OwnedMockSshServer` + `run_scoped_agent_scenario`. Infallible primitive clones before scope; all fallible setup inside scope; contains assertions for active tunnel with `is_tunnel = true`, real second host mismatch refusal, stale generation refusal, disconnect removing runtime while definition survives, bounded polling for port release, reconnect without auto-start, whole scenario bounded by 30s timeout + catch_unwind, and ALL AppState sessions enumerated before cleanup awaits without holding std guards across awaits, pending execution.
* `test_list_saved_port_forwards_waits_for_operation_gate`: Explicitly polls async list future to Pending with standard Context/Waker while operation gate is held, releases gate, and contains assertions for coherent definition/runtime pair returned, pending execution.

## 6. Frontend UI & Integration Layer (Slice 3)
Implemented user-facing persistent port-forwarding workflow with clear UI and strict desktop-only IPC client:

### 6.1 TypeScript Data Types & Exact Shapes
* Added separate explicit TypeScript saved types in [`src/types/workspace.ts`](file:///D:/irain/shell_axon/src/types/workspace.ts): `SavedPortForwardOwner` (`{ kind: 'host'; hostId: string } | { kind: 'reservation' }`), `SavedPortForwardDefinition`, `SavedPortForwardRuntime`, `SavedPortForwardRuleItem`, `SavedPortForwardsSnapshot`, and `StartSavedPortForwardRequest`.
* Existing `PortForwardRule` left unchanged for backward compatibility.

### 6.2 Client Service (`portForwardPersistenceClient.ts`)
* Implemented in [`src/services/portForwardPersistenceClient.ts`](file:///D:/irain/shell_axon/src/services/portForwardPersistenceClient.ts):
  * `listSavedPortForwards`: invokes `list_saved_port_forwards` -> `SavedPortForwardsSnapshot`.
  * `reloadSavedPortForwards`: invokes `reload_saved_port_forwards` -> `SavedPortForwardsSnapshot`.
  * `savePortForwardDefinition`: invokes `save_port_forward_definition` with `{ definition }` containing configuration fields ONLY.
  * `startSavedPortForward`: invokes `start_saved_port_forward` with `{ req: { rule_id, session_id, session_generation } }`. Reservation requires null session context; Host requires valid session ID and positive generation.
  * `stopSavedPortForward`: invokes `stop_saved_port_forward` with `{ ruleId }`.
  * `deleteSavedPortForward`: invokes `delete_saved_port_forward` with `{ ruleId }`.
* Desktop-only enforcement: throws honest unsupported/error when `isTauriEnvironment()` returns false, never falling back to browser storage or demo data.
* Precise native DTO validators enforce non-empty IDs, bounded length, array limits (<= 64), duplicate ID rejection, integer ports (1..65535), runtime identity matching definition, and exact owner/runtime invariants.

### 6.3 UI Components & SftpPanel Integration
* **`SavedPortForwardPanel.svelte`**:
  * Heading: `已保存的配置` with explanatory text `配置会保留，重启或重连后需手动启动。`.
  * Controls: manual refresh button, explicit disk-read retry button (`重试从磁盘读取`) when store has `load_error`, and `+ 保存转发配置` toggle.
  * Create Form: Local port, remote target, description, and explicit owner choice (`当前主机 SSH 隧道` vs `仅保留本地端口`). Without an active host, the Host option is disabled and unselected; never automatically defaults or falls back to Reservation. Buttons distinctly labeled `+ 保存转发配置` / `保存配置` (distinct from transient `+ 新建端口转发` / `保存规则`).
  * Display: All saved rows remain visible across host changes, showing owner badge, local port, complete target, status (`未启动 (已保存)`, `隧道转发中`, `端口已预留（未转发）`, `已暂停`, `规则异常`), traffic stats, and actions.
  * Action controls: Start enabled ONLY when owner is available, host matches, active session connected, and positive generation present. Stop releases runtime while retaining configuration; Delete removes definition and stops runtime; both refresh native snapshot on success and failure.
* **`SftpPanel.svelte` (port tab integration)**:
  * Primary `SavedPortForwardPanel` rendered above existing transient section.
  * Existing transient section labeled `临时转发（仅本次运行）` while preserving `SSH 端口隧道与转发映射` title.
  * Derived `transientPortForwards` excludes confirmed saved IDs from transient table without altering legacy registry ownership.
  * Settled saved mutations increment `nativeRegistryRevision`, set `portRegistryDirty = true`, and trigger port reconciliation.

### 6.4 Frontend Regressions & Harness
* [`src/__tests__/portForwardPersistenceClient.test.ts`](file:///D:/irain/shell_axon/src/__tests__/portForwardPersistenceClient.test.ts): unit tests covering desktop-only rejection, exact command invocations, DTO validation, strict owner/runtime invariant enforcement, and configuration-only save payload.
* [`src/__tests__/savedPortForwardPanel.test.ts`](file:///D:/irain/shell_axon/src/__tests__/savedPortForwardPanel.test.ts): 13 regression tests covering create+save without start, reload after remount without auto-start, explicit owner selection without silent fallback, host start context validation, reservation start, stop retaining configuration, failed delete refreshing stopped status, corrupt store retry retaining readonly rows, orphan rows, list/mutation ordering, context switch/unmount during pending actions, draft preservation on failure, and SftpPanel port tab integration hiding managed IDs.
* [`src/__tests__/fixtures/SavedPortForwardPanelHarness.svelte`](file:///D:/irain/shell_axon/src/__tests__/fixtures/SavedPortForwardPanelHarness.svelte): test harness providing host/session/generation update methods and optional SftpPanel mounting.

## 7. Staged Implementation Plan
1. **Slice 1 (Implemented Source Pending Execution)**: Native configuration store core, serde DTOs, and unit test suite.
2. **Slice 2 (Implemented Source Pending Execution)**: Native orchestration, AppState integration, Tauri IPC commands (`list_saved_port_forwards` async, `reload_saved_port_forwards`, `save_port_forward_definition`, `start_saved_port_forward`, `stop_saved_port_forward`, `delete_saved_port_forward`), operation gate, and offline integration test suite.
3. **Slice 3 (Implemented Source Pending Execution)**: Frontend UI (`SavedPortForwardPanel.svelte`), client service (`portForwardPersistenceClient.ts`), `SftpPanel.svelte` port tab integration, TypeScript definitions in `workspace.ts`, test harness, and frontend regression test suites.

## 8. Factual History & Checks Not Run
### Factual History
* **Worker 05 & 06**: Terminal ERROR503 due to model server capacity preserved; old raw records retained.
* **Worker 06 Closeout**: Core rustfmt was externally applied and checked PASS after closeout 06 (`.agy-worker-state/port-forward-persistence-core-test-closeout-20261117-06.codex-format.json`).
* **Worker 07**: Soft-denied; no source edits performed.
* **Worker 08**: Source-only review accepted (protected publication retained).
* **Worker 09**: Normal SUCCESS accepted as envelope; code/test review identified defects (sync list gate bypass, host save guard drop before persist, delete swallowing error, SecretStore import, std guard across await in test, fixture lifetimes).
* **Worker 10**: Addressed all concrete API and test defects (API01, API02, TEST01, TEST02, TEST03, TEST04, DOC01); restored `AppState::try_new_inner` to private visibility.
* **Worker 10 Format Record**: Codex mechanically executed rustfmt on `src-tauri/src/api/port_forward_persistence.rs` (`.agy-worker-state/port-forward-persistence-native-api-repair-20261117-10.codex-format.json`, before SHA256 `7C937F56B75F55AEBA57B0553AEF88258B571E57667893D950AB1540B31CAB6C`, after SHA256 `0B2B919EFFAE1E0E8B429B47BC0A727FF5F99A94DAAC2F2F5F5308B49F705575`, apply exit 0, check exit 0 PASS; worker itself did not run formatter).
* **Worker 11**: Implemented initial user-facing frontend persistence workflow: `SavedPortForwardPanel.svelte`, `portForwardPersistenceClient.ts`, `SftpPanel.svelte` port tab integration, `workspace.ts` type definitions, `SavedPortForwardPanelHarness.svelte`, `portForwardPersistenceClient.test.ts`, and `savedPortForwardPanel.test.ts`. Updated `test_real_filesystem_collision_and_delete_failure` in `src-tauri/src/api/port_forward_persistence.rs` to capture core `store.snapshot()` before collision and assert exact full confirmed store snapshot equality after failed save and failed delete.
* **Worker 12 (port-forward-persistence-ui-repair-20261117-12)**:
  * **Real Initial Gates Recorded**:
    * Typecheck diagnostic: 13 errors and 0 warnings in `src/__tests__/portForwardPersistenceClient.test.ts` (`.agy-worker-state/port-forward-persistence-ui-20261117-11.codex-20261117T051554596008Z.check.log`).
    * Targeted test diagnostic: 3 targeted files, 65 total tests (55 pass, 10 fail: 8 legacy regressions in `portForwardOwnerBinding.test.ts` due to unhandled `list_saved_port_forwards` command in legacy test mocks and generic selector stealing; 2 in `savedPortForwardPanel.test.ts` due to `actionError` clearing during reload and ordering test trying Add while initial loading disabled it) (`.agy-worker-state/port-forward-persistence-ui-20261117-11.codex-20261117T051554596008Z.targeted.log`, receipt `.agy-worker-state/port-forward-persistence-ui-20261117-11.codex-20261117T051554596008Z.gates.json`).
  * **State Repairs Implemented**:
    * **UI01/UI02 (Lifecycle, readiness & context epoch)**: In `SavedPortForwardPanel.svelte`, added strict `snapshotConfirmed` gating on all handlers and buttons. Added monotonic context epoch tracking `activeHostId`, `activeSessionId`, `activeSessionStatus`, and `activeSessionGeneration` (with A-B-A detection); context change clears stale errors and requalifies create form owner so drafts opened for Host A cannot save to Host B. Draft versioning prevents late save settlement from closing/overwriting newer user edits. Preserved draft inputs on save failure. Retained last-known snapshot rows marked unconfirmed when reads fail; rendered explicit unconfirmed notice instead of ready-empty table when initial read fails. Allowed explicit stop on unconfirmed rows while blocking start/save.
    * **UI03 (Error & settlement feedback)**: Separated independent read/sync errors (`syncError`) from user mutation errors (`actionError`); `loadSnapshot` no longer clears `actionError`, preserving failed delete error message while rendering refreshed stopped runtime. After every attempted mutation settles (success or failure), safely notified captured parent settlement callback and reconciled native truth. In `SftpPanel.svelte`, guarded parent destruction in callbacks and marked registry dirty/unconfirmed.
    * **IPC01 (DTO validation & type narrowing)**: In `portForwardPersistenceClient.ts`, enforced strict validation: missing runtime rejected (only explicit null means not running), arrays/nonobjects rejected, `forward_type` strictly `'local'`, status restricted to `'active' | 'paused' | 'error'`, local port range 1024..65535, bounded IDs (<= 128 chars), safe non-negative integer counters, safe positive integer generation for host start, and explicit null context for reservation. Enforced outbound request validation and verified save/start responses match requested config/session. In `workspace.ts`, narrowed `SavedPortForwardRuntime.forwardType` to `'local'` and `status` to `'active' | 'paused' | 'error'`.
    * **STYLE01 (Style isolation & integration)**: Implemented concise, self-contained CSS in `SavedPortForwardPanel.svelte` using feature-specific classes (`.saved-status-box`, `.btn-saved-refresh`, `.btn-saved-retry`, `.btn-add-saved`, `.saved-add-form`, `.saved-form-row`, `.btn-submit-saved`, `.saved-table-scroll-wrap`, `.saved-data-table`, `.saved-badge-type`, `.saved-badge-owner`, `.saved-status-tag`, `.saved-action-btn`). Removed generic class names (`.tool-status-box`, `.btn-sub-action`, `.btn-refresh-mini`, `.action-link`, `.add-port-form`) to prevent selector stealing by legacy tests. Made transient section in `SftpPanel.svelte` explicitly targetable (`data-testid="transient-pf-section"`).
    * **TEST01/TEST02 (Tests & teardown hardening)**: Fixed all 13 TypeScript errors in `portForwardPersistenceClient.test.ts` with presence guards. In `portForwardOwnerBinding.test.ts`, added `withSavedPortForwardsDefault` in `beforeEach` returning valid empty ready snapshot for `list_saved_port_forwards` while delegating all other commands to per-case handlers unchanged. In `savedPortForwardPanel.test.ts`, repaired Test 10 ordering scenario to start from confirmed snapshot before initiating concurrent read/mutation. Hardened `afterEach` with guaranteed DOM and global descriptor cleanup in `finally` and non-swallowed error propagation. Added 9 direct deferred regressions (tests 14-22).
  * **Native Code Status**: Native implementation and added tests remain completely FROZEN and untouched.
* **Worker 13 (Current Closeout - port-forward-persistence-ui-closeout-20261117-13)**:
  * **Actual 12 Gate Diagnostics Recorded**:
    * Typecheck diagnostic: 0 errors, 4 warnings in `src/components/SavedPortForwardPanel.svelte:62-65` (`state_referenced_locally`) (`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-ui-repair-20261117-12.codex-20261117T054336042463Z.check.log`).
    * Targeted test diagnostic: 3 test files, 74 tests (69 pass, 5 fail) (`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-ui-repair-20261117-12.codex-20261117T054336042463Z.targeted.log`):
      * 2 client invariant tests failed because test runtime payloads omitted required `error_message: null`.
      * Test 10 ordering failed because save was attempted while `loadSnapshot` set `loading = true`, which deliberately refuses save command dispatch.
      * Test 13 SftpPanel integration failed because its saved runtime fixture omitted `error_message: null`.
      * Test 17 draft preservation failed because synthetic input event was dispatched without bubbles, missing Svelte 5 delegated input listener, and production lacked draft versioning on local-port and remote-target inputs.
  * **Closeout Source Corrections Implemented**:
    * **WARN01 (Svelte warnings elimination)**: In `SavedPortForwardPanel.svelte`, initialized `prevHostId`, `prevSessionId`, `prevStatus`, and `prevGeneration` as typed sentinels (`undefined`) rather than capturing reactive props in local variable declarations; existing initial `$effect` observation populates them on mount, cleanly eliminating all 4 warnings while preserving monotonic context epochs and A-B-A detection.
    * **FIXTURE01 (Fixture baseline repair)**: In `portForwardPersistenceClient.test.ts`, added complete valid baseline (`error_message: null`) to the two Reservation and Host invariant test payloads while keeping deliberately invalid owner/session fields and exact assertions. In `savedPortForwardPanel.test.ts`, added `error_message: null` to case 13's saved runtime fixture. Strict client decoding is fully preserved.
    * **ORDER01 (Allowed ordering sequence in Test 10)**: In `savedPortForwardPanel.test.ts`, restructured Test 10 to execute an allowed ordering sequence: initial confirmed snapshot -> submit deferred save (assert exact native call with full payload) -> explicitly trigger refresh while save is in flight -> resolve save with full response matching submitted configuration -> fresh reconciliation read returns actual saved rule -> resolve old slow read last -> assert newer saved rule is not overwritten and verify no-auto-start (`未启动`). Both deferred promises are registered and settled in `cleanupDeferreds`.
    * **DRAFT01 (Draft protection & bubbling events in Test 17)**: In `SavedPortForwardPanel.svelte`, added `oninput={() => { draftVersion++; }}` to `draftLocalPort` and `draftRemoteTarget` inputs so edits to any form field increment draft version. In `savedPortForwardPanel.test.ts`, updated Test 17 to dispatch bubbling input events (`new Event('input', { bubbles: true })`) and extended regression to independently cover description, local port, and remote target modifications while a valid deferred save is pending with actual captured payload returned.
    * **COUNTERS & NOTIFICATION (Monotonic revision & reload settlement)**: In `SavedPortForwardPanel.svelte`, updated `confirmedMutationRevision` using `Math.max(confirmedMutationRevision, capturedRev)` across all settled mutation branches (`handleSave`, `handleStart`, `handleStop`, `handleDelete`, `reloadFromDisk`). In `reloadFromDisk`, captured parent settlement callback and guaranteed notification in `finally` exactly once on success, failure, context-stale, or unmounted completion while view writes remain guarded. Added direct regression Test 23 in `savedPortForwardPanel.test.ts` covering failed/stale reload settlement notification.
    * **MOCK01 (Unnested mock helper in legacy tests)**: In `portForwardOwnerBinding.test.ts`, stopped monkeypatching `invokeMock.mockImplementation` in `beforeEach` (which previously accumulated wrappers across all cases). Defined standard helper `setupInvokeMock` calling original Vitest `mockImplementation` with `withSavedPortForwardsDefault(handler)` across all 35 legacy setup call sites; preserved all legacy assertions, handler bodies, call counts, errors, and PF08/PF09 contexts.
    * **LIFETIME01 (Teardown hardening)**: In `savedPortForwardPanel.test.ts`, captured original `__TAURI_INTERNALS__` property descriptor in `beforeEach`. In `afterEach`, wrapped all awaited unmounts, callbacks, settlements, and ticks in an outer `try/finally` that always restores the descriptor, mocks, and DOM even on cleanup failure; observed all tracked deferred promises before invoking cleanup callbacks; settled any unhandled deferreds as observed failures to prevent teardown hangs; restored environment before throwing accumulated failures.
  * **Native Code Status**: Native implementation and integration tests remain completely FROZEN and untouched.

### Checks Not Run
* **Compiler & Cargo Tests**: `cargo check`, `cargo test`, and `cargo clippy` remain strictly NOT_RUN in this worker phase (no process/command execution permitted under read/edit-only worker boundary).
* **Frontend Tests & Typechecks**: `npm test` / Vitest, `svelte-check`, and `tsc` remain strictly NOT_RUN. All tests contain assertions pending execution by Codex outside. No passing counts or completed feature claims.
* **Format Execution**: No rustfmt or prettier execution was invoked by worker (process commands prohibited).
* **Runtime Verification**: No application runtime launch or live UI execution was performed. All checks remain NOT_RUN.

### Concrete Invariants
* **Explicit User Activation**: Rules and tunnels must NEVER automatically start upon reconnect or restart. Explicit user trigger is required; contains assertions in implemented test suite, pending execution.
* **Frontend Alignment**: Frontend uses exact DTO shapes: `StartSavedPortForwardRequest { rule_id, session_id, session_generation }` and `SavedPortForwardsSnapshot` with `forward_type: "local"` snake_case serde representation.


## Codex 独立验收与本阶段结论 — 2026-11-17

本节记录实际执行结果。前文各 AGY 只读/编辑阶段的 NOT_RUN 是历史事实，不代表此处 Codex 后续检查未执行。失败记录、返修前源码及所有旧证据均保留。

- 功能范围：显式保存本地转发配置及 Host/Reservation 归属；应用重启后恢复配置。启动必须由用户触发；断线、重连和重启均不自动启动。停止保留配置，删除失败保留已确认配置并按实际运行状态显示错误；缺失主机不重新归属或自动降级。
- AGY 14 的实际改动仅将测试中的 unsafe RawWaker 替换为安全的 Waker::noop().clone()。随后 Codex rustfmt 只对一条新增断言换行；原文件和原始格式失败输出均保留。
- 首次 cargo check --offline --locked --tests 实际退出 101：一个模拟 SSH 测试闭包缺少 move，两个旧 e2e PTY 测试缺少 keepalive_timeout_signal 参数。AGY 16 只修改这三个测试调用，未改生产逻辑或前端，实际差异由 Codex 独立审阅。
- 前端：svelte-check 实际退出 0，0 errors / 0 warnings；75 项定向回归通过；默认并行全量 996 项 / 57 文件通过。原生返修后全部前端源码哈希仍一致，无需重复执行。证据：`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-ui-closeout-20261117-13.codex-20261117T060851431499Z.gates.json`。
- 原生：两份新模块的 rustfmt --check 通过；cargo check --offline --locked --tests 退出 0，包含旧 e2e 测试目标的编译检查。编译日志仍包含 unused/dead_code 等警告，不宣称 Rust 零警告。
- 原生实际执行：配置存储 8 项、保存/恢复及会话接口 9 项、端口转发生命周期 10 项，共 27 项通过，0 failed / 0 ignored。Windows 目录联接拒绝测试使用真实的专属 junction，Windows 文件共享锁失败路径也实际执行。SSH 正向用例仅使用本机自有内存模拟服务，不是生产服务器或 Docker 联调。
- 原生原始日志及结果：`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-native-validation-20261117-15.codex-20261117T070908064033Z.format.log`、`.check.log`、`.store.log`、`.api.log`、`.runtime.log`；结果清单：`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-native-validation-20261117-15.codex-20261117T070908064033Z.gates.json`。各命令的真实 PID、创建 FILETIME、自然退出码和日志 SHA256 均记录，未将进程消失直接当作成功。
- 构建缓存持续复用同一目录。最后检查后完成精确绝对路径、全部祖先/后代、唯一自有 junction 和实际进程身份/退出核对，完整清单保存在首次删除之前。junction 未被遍历，仅作非递归移除；其余按清单逐项自底向上删除。
- 实际清理：`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-20261117.cargo-target` 与 `D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-20261117.fixtures`，共 7,757 个条目、2,281,568,875 逻辑字节（约 2.12 GiB）。两个根目录均已不存在；删除内容仅为本轮可再生成 Cargo 缓存与合成测试夹具，不含用户数据。
- 清理完整清单：`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-native-validation-20261117-15.codex-20261117T070908064033Z.cleanup-inventory.json`；实际清理回执：`D:\irain\shell_axon\.agy-worker-state\port-forward-persistence-native-validation-20261117-15.codex-20261117T070908064033Z.cleanup.json`。所有源码、.git、依赖、既有程序/安装包/资源、源码备份（含 target/_t11_bak）、试用档案及原始/历史证据保留。既有 src-tauri/target 顶层仍为 478 项，本轮没有生成 dist。
- 尚未执行：应用生产构建、重新打包、窗口/真实服务验收或安全扫描。现有试用程序 `D:\irain\shell_axon\output\trial-snippet-search-20261116-01\shellaxon.exe` 未修改，SHA256 仍为 `67059F39A45B67D06722D97E3925488713704A00E3D4B60B4A622D2372C3820D`，不宣称其包含本阶段新功能。
