# Transport reliability fixes — 2026-11-25

Four review findings are addressed without widening any transport's authority.

## 1. RDP frames and input

- **Open before connect**: the frontend registers per-host frame listeners
  independently of the native stream. `subscribeRdpFrames` works before
  `connect_rdp_session` returns, so a viewer mounted first still receives the
  first frame.
- **Tab reopen**: the frontend maintains one RGBA desktop snapshot per host and
  applies every damage rectangle into it. A reopened viewer receives the
  accumulated desktop as one full-size frame, not just the last small rectangle.
  `releaseRdpFrames` drops the snapshot and notifies listeners with `null`.
- **Input ownership**: each connected `(sessionId, generation)` owns its pending
  queue, held keys, dispatched keys, and animation frame. Switching desktops
  discards the old queue; keys already dispatched receive a release event sent to
  the **old** session/generation, never to the new one. Blur releases currently
  held keys in the same owner.
- **Shared 20 s budget**: `open_rdp_session` wraps TCP connect, TLS, CredSSP and
  RDP finalization in one `RDP_CONNECT_TIMEOUT` (20 s). A stalled peer closes the
  socket on timeout; a dropped caller cancels the thread's connect future. The
  stalled-negotiation test uses a shorter injected budget.

## 2. RDP certificate persistence

- `trust` and `remove` build a candidate map, write it through
  `StorageManager::save_envelope`, and only then swap the in-memory map.
- A write failure returns an error and leaves both memory and the last persisted
  file unchanged. `remove` also requires the fingerprint shown in the native
  dialog, so a pin changed while the dialog was open is not silently deleted.
- `verify` refresh of `last_verified_utc` follows the same write-then-commit
  order. The storage-failure test blocks the atomic `.tmp` path and asserts the
  old pin survives in memory and after reload.

## 3. Forwarding and jump waits

- SOCKS5 CONNECT keeps its absolute deadline, including the success/failure
  reply write.
- Remote forwarding requests and cancels use a 10 s `FORWARD_REQUEST_TIMEOUT`;
  jump/target `direct-tcpip` opens use the transport timeout.
- A remote start first reserves a visible `starting` rule (not a tunnel) and
  releases the global operation gate before the SSH round trip. Other rules can
  be listed and stopped while that reply is pending; stop flips the rule cancel
  flag and the SSH wait observes it.
- If a forwarding request may have been sent but its result cannot be confirmed
  (deadline/cancel while the request future was polled), the SSH transport is
  aborted so a stale server-side listener cannot be inherited. The surfaced
  error says the session was closed and must be reconnected. A confirmed server
  denial does not abort the session.
- `cancel_tcpip_forward` failures also abort the transport. Disconnect itself is
  bounded to 1 s before the same abort path.

## 4. Serial / TIL credentials

- The host form snapshots credentials only for transports that use them:
  password for SSH-password and RDP; private key/passphrase/key path only for
  SSH non-Agent. Switching to Serial or TIL discards hidden SSH drafts and does
  not call `setHostCredentials`.
- `set_host_credentials_impl` rejects Serial and TIL host records outright, and
  rejects private-key/passphrase/key-path fields for RDP (password only). The
  checks run before any secret is written, so a mixed request cannot persist a
  password and then fail on the SSH fields.

## Follow-up review fixes (round 2)

- **Closing a pending RDP tab (P1)**: the native manager tracks a host-scoped
  cancellation token for the handshake. Closing the tab awaits
  `cancel_rdp_connect` before a reconnect starts; a late successful result is
  discarded when its frame stream is no longer current, and App's per-host
  attempt counter prevents republishing a closed session. RDP response writes
  are now cancel-aware, so a stuck network write cannot keep the session loop
  alive after close.
- **SSH auto-disconnect and forwards (P2)**: the PTY EOF/keepalive callback now
  calls `stop_all_for_session`, releasing idle local/SOCKS listeners instead of
  leaving them occupying ports until the next connection.
- **Local-forward channel deadline (P2)**: local forwarding now opens its
  `direct-tcpip` channel through the same 10 s, cancel-aware path used by
  SOCKS5 and remote forwarding, so stopping a rule ends the wait.
- **Rapid same-desktop switch (P2)**: the viewer records the latest input owner
  per `(sessionId, generation)`; a stale release is suppressed if a newer owner
  for the same desktop exists, preventing a just-sent press from being released.
- **Auth-method drafts (P2)**: host-form snapshots are gated by both protocol
  and auth method: password only for SSH-password/RDP, key material only for
  SSH key auth. Switching methods no longer submits hidden drafts.
- **Cancel a waiting remote start (P3)**: the panel tracks a start owned by the
  row itself, renders `取消启动` before a runtime row exists, and lets that
  action call the native stop path without waiting for the start to return.

## Follow-up review fixes (round 3)

- **RDP close before the native task starts (P1)**: every connect carries a
  per-host sequence (seeded from wall-clock milliseconds, so it stays increasing
  across a webview reload). `cancel_rdp_connect` records the cancelled sequence
  even when no pending token exists; a connect whose task Tauri had not polled
  yet observes the watermark and returns before opening a socket. The pending
  record is now removed by a scope guard on every return path, so later
  cancellations cannot miss it.
- **RDP publication gap (P1)**: cancellation is re-checked after the handshake
  and again after the actor is created but before the session is published. If
  the close still loses the race at the very end, the frontend awaits
  `close_session` for the late connected result instead of discarding it. A
  closed tab can therefore no longer leave a background RDP connection.
- **Input across RDP viewer rebuilds (P2)**: input owners and send chains moved
  to a shared coordinator. A replacement viewer inherits keys the previous
  owner still held, re-presses them, and releases keys that were pressed but
  already lifted. Native batches are serialised per desktop, so an old viewer's
  late release cannot overtake the new viewer's press; if a newer owner exists,
  the old release is suppressed because the state was handed over.
- **Cancel a remote start that loses the registration race (P2)**: if the
  panel's stop returns false because the native rule was not registered yet,
  the cancel intent is retained and the start path stops the rule again once
  `start_saved_port_forward` returns. Only the panel-owned start keeps the
  cancelling state; an orphan `starting` runtime reports that the cancel is not
  yet confirmed instead of pretending it succeeded.
- **Late credential responses (P2)**: `openEditModal` captures the modal
  generation and host id; a credential status response for a closed editor or a
  different host is dropped, and its completion no longer clears the current
  modal's loading state. A key path from host A can no longer appear in host B's
  form and be saved into B's configuration.

## Follow-up review fixes (round 4)

- **Close during pre-connect cleanup (P1)**: a connect now reserves its
  sequence *before* awaiting old-session cleanup. The cleanup cancels only older
  sequences; if the user closes the tab during that wait, the close reserves a
  newer sequence and the waiting connect returns without dialling. The sequence
  tracker lives in `services/connectAttempts.ts` and is covered for the
  close-during-cleanup and webview-reload ordering cases.
- **Late native RDP request (P2)**: the manager rejects a request that is
  cancelled or older than the host's newest sequence before it can replace the
  pending token, advance the generation, or return a connected session. A stale
  request therefore cannot cancel a newer handshake, and never hands another
  attempt's live session id to the old frontend for it to close.
- **Input adoption after a rebuild (P2)**: only keys present in the previous
  owner's `dispatched` map are re-pressed. A key that was still in the cleared
  animation-frame queue never reached the desktop and is not replayed.
- **Cancelled start marker (P2)**: a successful stop removes the pending cancel
  intent and records only a per-start "expected failure" flag. The completed
  start no longer stops a future start of the same rule, while the expected
  start failure remains unreported.

## Follow-up review fixes (round 5)

- **Stale cleanup closing a new session (P2)**: `closeHostSession` is bound to
  the attempt that requested it. After each await it re-checks that attempt; a
  newer connect/close abandons the cleanup before it can release frames, clear
  lifecycle state, or touch `sessions`. It closes only the session id captured
  when it started, and removes that entry only if it is still the current one.
- **Native registration race (P2)**: the newest-sequence check and all setup
  side effects (generation advance, session cancellation token, pending token)
  run under one write lock. A late request that passed the check can no longer
  be overtaken between the check and registration and overwrite a newer pending
  token.
- **Queued input after leaving RDP (P2)**: an input owner has a `retired` flag.
  Batches waiting in the shared chain re-check it immediately before calling
  native and are skipped; the native client also re-checks after its dynamic
  import, closing the module-load window. Only the final key releases are
  allowed to run for a retired owner.
- **Per-start cancellation markers (P3)**: cancellation and expected-failure
  markers live in `services/startCancelTokens.ts` and are keyed by
  `(ruleId, startToken)`. A marker from an earlier start is never consumed by a
  later start, so a real start failure cannot be hidden and an old cancellation
  cannot stop the new rule.

## Verification

- `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --locked`: **837 lib passed, 8 ignored; e2e_docker 29 passed**.
- New Rust tests: stalled initial RDP negotiation timeout/socket close; RDP pin
  storage failure keeps the last persisted record; pending RDP handshake
  cancellation publishes no session; a close that arrives before the task is
  polled prevents the socket dial and the connect watermark only covers its own
  attempt; a stale request leaves a newer pending token and live session
  untouched; SSH EOF removes the session's forwarding rules and releases the
  port; remote start stays listable and stoppable while the SSH client lock is
  held; native credential rejection for Serial/TIL and mixed RDP requests.
- Frontend: **67 files / 1040 tests passed** (`--maxWorkers=8`; an all-worker
  run on this machine flaked in the pre-existing fake-clock remote-log test,
  which passes alone); `svelte-check` 0 errors/0 warnings; production build
  succeeds. New tests cover frame delivery before connect, accumulated-damage
  replay on tab reopen, queued/dispatched key ownership across desktop
  switches, a rapid same-desktop switch with a stale release, a queued key never
  being replayed after a rebuild, a rebuilt viewer re-pressing a still-held
  dispatched key, a retired viewer dropping batches still waiting in the shared
  send chain while final releases still go out, a late connected RDP result
  being closed explicitly, connect sequences superseded by a close during
  cleanup and kept increasing across reload, protocol/auth-method-scoped
  credential submission, cancelling a waiting remote start (including a stop
  that arrives before native registration and a successful stop not affecting
  later starts), per-start cancellation tokens not hiding a later start's
  failure, and a late credential response not filling another host's form.

## Boundaries

- Real Windows RDP interoperability, real OpenSSH forwarding under
  `AllowTcpForwarding=no`, physical serial hardware, packaged desktop acceptance,
  and the final security scan remain outstanding.
