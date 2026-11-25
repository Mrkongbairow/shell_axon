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

## Verification

- `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --locked`: **832 lib passed, 8 ignored; e2e_docker 29 passed**.
- New Rust tests: stalled initial RDP negotiation timeout/socket close; RDP pin
  storage failure keeps the last persisted record; remote start stays listable
  and stoppable while the SSH client lock is held; native credential rejection
  for Serial/TIL and mixed RDP requests.
- Frontend: **61 files / 1023 tests passed**; `svelte-check` 0 errors/0 warnings.
  New tests cover frame delivery before connect, accumulated-damage replay on tab
  reopen, queued/dispatched key ownership across desktop switches, and
  protocol-scoped credential submission.

## Boundaries

- Real Windows RDP interoperability, real OpenSSH forwarding under
  `AllowTcpForwarding=no`, physical serial hardware, packaged desktop acceptance,
  and the final security scan remain outstanding.
