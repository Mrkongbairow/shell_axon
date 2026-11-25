# Remote (R) Port Forwarding Progress — 2026-11-20

## 1. Status

Remote forwarding is implemented under the restricted scope defined in
[`docs/security/remote-forward-threat-design.md`](security/remote-forward-threat-design.md):

- SSH server listens on **its** `127.0.0.1:<port>` only.
- Every accepted connection is carried back over a `forwarded-tcpip` channel.
- The client dials **only** a local `127.0.0.1:<port>` target.
- The rule is host-bound (live, host-key-verified session), has no offline reservation,
  and is never started automatically.
- Start is an explicit per-rule user action; AI output cannot create or start it.

## 2. Implementation

### Native

| File | Change |
| --- | --- |
| `src-tauri/src/session/port_forward.rs` | `ForwardTarget::Remote`; `RemoteForwardTable`/`RemoteForwardRoute`; async `start_remote_forward`; cancel watcher; `relay_remote_forward_channel` |
| `src-tauri/src/session/transport.rs` | `SshClientHandler::server_channel_open_forwarded_tcpip`; `SshSessionHandle::request_remote_forward` / `cancel_remote_forward`; shared route table |
| `src-tauri/src/session/manager.rs` | generation binding for remote rules; `start_remote_forward_for_verified_host` with pre/post active-session checks |
| `src-tauri/src/api/port_forward_persistence.rs` | remote start branch (guard scope dropped before the SSH round-trip); remote reservations rejected |
| `src-tauri/src/session/port_forward_store.rs` | remote definitions require host ownership; loopback target enforced by rule validation |

Behavioural details:

- `tcpip_forward("127.0.0.1", port)` is called only after the route is registered; a
  denial removes the route and returns an error.
- The rule is published only after the server accepts. Disconnect/generation change in
  the request window tears the rule down.
- Stop/delete/disconnect flips the cancel flag; a watcher removes the route immediately
  (new channels are refused) and best-effort calls `cancel_tcpip_forward`.
- Incoming `forwarded-tcpip` channels are admitted only for `connected_address ==
  "127.0.0.1"` and an active route for that port; everything else is closed without
  dialling.
- Per-rule connection cap (32), idle timeout (300 s), rule cap (64), and byte counters are
  shared with local forwarding.

### 2026-11-25 reliability follow-up

- `tcpip_forward` / `cancel_tcpip_forward` wait at most 10 s
  (`FORWARD_REQUEST_TIMEOUT`). Jump and target `direct-tcpip` opens use the
  transport timeout.
- A remote start reserves a visible `starting` rule (not a tunnel) and releases
  the global operation gate before the SSH round trip. Other rules can be listed
  and stopped while the reply is pending.
- If any forwarding request was polled but its result cannot be confirmed, the
  SSH transport is aborted and the error states that the session was closed and
  must be reconnected. A confirmed server denial does not abort the session.
  Cancellation failures also abort; disconnect is bounded to 1 s.

### Frontend

- Saved definitions/runtime DTOs accept `remote`.
- `SavedPortForwardPanel` adds `Remote (R)`, shows the loopback-only warning, labels the
  port as the remote listen port, disables reservation, and submits the local target.
- IPC client validates `127.0.0.1:<1..65535>` and host ownership before invoking native
  code, and re-checks the response.

## 3. Verification

Executed 2026-11-20 with a dedicated Cargo target and external fixture root:

- `cargo fmt --check`: exit 0.
- `cargo clippy --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --locked`: **801 lib passed, 0 failed, 8 ignored; `tests/e2e_docker.rs` 29
  passed** (exit 0). The new `test_remote_forward_carries_traffic_back_to_local_target`
  passed against the in-process SSH fixture.
- Frontend: **58 files / 1012 tests passed**; `svelte-check` 0 errors / 0 warnings.
  `savedPortForwardPanel.test.ts` covers Remote render/start, warning, reservation
  disablement, non-loopback rejection, and the saved payload shape.
- The test SSH fixture implements `tcpip_forward` / `cancel_tcpip_forward` and opens real
  `forwarded-tcpip` channels, so the test proves remote listener → client → local target
  bytes rather than only channel construction.

## 4. Not covered

- No real OpenSSH server campaign; server `AllowTcpForwarding` disabled behaviour is not
  exercised.
- No packaged installer or GUI acceptance run.
- Remote Unix sockets, `GatewayPorts` wildcard binds, port 0 allocation, and
  auto-reconnect re-establishment are out of scope.
- A malicious server that ignores the requested loopback bind remains a residual risk
  documented in the threat design.
