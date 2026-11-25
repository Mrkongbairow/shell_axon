# Serial Console Transport — 2026-11-23

## 1. Status

The `Serial` host protocol is implemented as a local console transport:

- The operator chooses an OS serial device (`COM1..COM256` on Windows; a
  ` /dev/tty*` or `/dev/serial/*` path on Unix).
- The device is opened only for an explicit user-initiated session.
- Fixed line settings: 8 data bits, no parity, 1 stop bit, no flow control.
- Baud rate is stored per host: 1200, 2400, 4800, 9600, 19200, 38400, 57600,
  115200, or 230400.

## 2. Security boundaries

- **Device allowlist**: arbitrary file paths, raw device namespaces
  (`\\.\PhysicalDriveN`), traversal, whitespace, and control characters are
  rejected before any native open call.
- **No silent hardware access**: opening a device is a direct user action; the
  app never probes or enumerates serial devices in the background.
- **Isolated trial**: the `--isolated-trial` profile rejects Serial connections.
- **No network authority**: a serial session has no SSH handle, host key,
  credential vault entry, SFTP, port forwarding, jump routing, or host tools.
  Those panels fail closed / require SSH.
- **Bounded input/output**: input is capped at 4096 bytes per submission with a
  64-entry queue; output is read in 8 KiB chunks, normalized into the same
  bounded ring used by SSH PTY output, and emitted through the existing terminal
  event channel.
- **Honest lifecycle**: an open failure produces an `error` session with the
  native error; a device read/write failure emits an `error` terminal state and
  advances the session generation. No phantom connected terminal is created.

## 3. Implementation

| File | Change |
| --- | --- |
| `src-tauri/src/session/serial.rs` | Port open, actor loop, input queue, output events/ring, error handling |
| `src-tauri/src/session/manager.rs` | `connect_serial_host_detailed`, serial actor registry, input routing, disconnect/reconnect cleanup |
| `src-tauri/src/api.rs` | Serial connect branch, jump rejection, isolated-trial rejection, recency/endpoint comparison |
| `src-tauri/src/hosts/model.rs` | `serial_baud_rate` field, device-path and baud validation |
| `src/components/ConnectionManager.svelte` | Serial protocol option, device/baud fields, SSH-only fields hidden |
| `src/services/tauriClient.ts`, `src/types/workspace.ts` | Host payload/response mapping |

Dependency: `serialport` 4.10 (MPL-2.0), default features disabled so no
libudev requirement is added on Linux.

## 4. Verification

- `cargo fmt --check`: exit 0.
- `cargo clippy --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --locked`: **807 lib passed, 0 failed, 8 ignored; `tests/e2e_docker.rs`
  29 passed** (exit 0). New tests cover Windows/Unix device allowlists, baud
  validation, serial host profile validation, bidirectional byte flow through the
  actor (TCP-loopback fixture), read-failure error state, and the manager's
  invalid-device error session.
- Frontend: **58 files / 1013 tests passed**; `svelte-check` 0 errors / 0 warnings.
  The host form test verifies the Serial option, device/baud fields, hidden
  SSH-only fields, and the `port: 0` + `serialBaudRate` payload.
- No physical serial device was available for this pass. Real hardware
  acceptance (USB-serial adapter, unplug/replug, driver errors) remains pending
  and must be performed explicitly before claiming hardware readiness.

## 5. Not covered

- 2026-11-25: the host form no longer submits hidden SSH credential drafts when
  switching to Serial, and `set_host_credentials` rejects Serial host records
  outright. See `docs/TRANSPORT_RELIABILITY_20261125.md`.
- Parity, data-bit, stop-bit, and flow-control configuration beyond 8N1.
- Serial break signals, modem control lines (DTR/RTS), and binary file transfer.
- Device enumeration UI; the operator enters the device path.
- VNC/RDP/TIL transports.
- Packaged installer and desktop acceptance.
