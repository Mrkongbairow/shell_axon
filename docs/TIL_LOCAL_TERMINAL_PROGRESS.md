# TIL Local Terminal

## 1. Status

The `TIL` host protocol is implemented as a local terminal transport:

- One explicitly user-initiated local shell per host record.
- The user approves the shell in a native dialog. The dedicated terminal window
  receives the PTY output, while the workspace tab displays session status.
- Native PTY: ConPTY on Windows, openpty on Unix.
- Shell selection is an allowlist, not an arbitrary executable path:
  - Windows: `local`/`default` (Windows PowerShell), `powershell`, `pwsh`, `cmd`.
  - Unix: `local`/`default` (`$SHELL` when supported, else `/bin/sh`), `bash`, `zsh`, `sh`.
- The host record's `host` field carries the shell selector; `port` is always 0.

## 2. Security boundaries

- **No arbitrary execution from host data**: the selector is resolved to a
  fixed program; arguments, paths, and extra shell options are rejected.
- **Explicit start only**: opening a TIL host is a user action; nothing spawns
  a local shell on startup, reconnect, or AI request.
- **Isolated trial**: `--isolated-trial` rejects TIL connections.
- **No network authority**: TIL sessions have no SSH handle, host key,
  credentials, SFTP, port forwarding, jump routing, or host tools.
- **Bounded input/output.** The PTY uses 4096-byte input submissions, a 64-entry
  queue and 8 KiB reads. Each local session has its own output store. Output
  reaches the window on a dedicated Tauri channel.
- **Input readiness.** Input and native resizing start only after attachment and
  the connected event have both succeeded. Exit and failure stop input even if
  the other startup signal arrives later.
- **Lifecycle**: closing the session kills the child and drops the PTY; a
  reader failure emits an Error state and advances the generation. A normal
  shell `exit` emits an Exit state with the child's exit code.

## 3. Implementation

| File | Change |
| --- | --- |
| `src-tauri/src/session/til.rs` | PTY open, shell spawn, controller/reader threads, input/resize/close, exit handling |
| `src-tauri/src/session/manager.rs` | `connect_til_host_detailed`, actor registry, input/resize routing, disconnect/reconnect cleanup |
| `src-tauri/src/api.rs` | Native confirmation, window ownership, channel attachment, window-bound input and resize |
| `src-tauri/src/hosts/model.rs` | TIL shell allowlist/resolution, port-0 validation |
| `src/components/ConnectionManager.svelte` | TIL option, shell selector, hidden SSH/network fields |
| `src/main.ts`, `src/components/LocalTerminal.svelte` | Window selection, local terminal display, preferences, clear and exit feedback |
| `src/App.svelte`, `src/components/TerminalPanel.svelte` | Explicit launch, workspace status and switching between protocols |
| `src/services/tauriClient.ts`, `src/types/workspace.ts` | Host payload/response mapping (no new field) |

Dependency: `portable-pty` 0.9 (MIT).

## 4. Verification

The frontend regressions added on 2026-12-14 exercise both startup orderings,
input failures, resize, preferences, exit and late callbacks with a simulated
window channel. The workspace tests exercise switching between SSH, TIL, Serial
and RDP with a simulated IPC boundary. Desktop confirmation and the native PTY
still require separate packaged testing.

### Original verification on 2026-11-23

- `cargo fmt --check`: exit 0.
- `cargo clippy --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --locked`: **811 lib passed, 0 failed, 8 ignored; `tests/e2e_docker.rs`
  29 passed** (exit 0). New tests cover Windows/Unix shell allowlists, TIL host
  validation, a real PTY roundtrip (spawn shell, computed `6*7` output, `exit`,
  Exit state), and the manager's invalid-shell Error session.
- Frontend: **58 files / 1014 tests passed**; `svelte-check` 0 errors / 0 warnings.
  The host form test verifies the TIL option, shell selector, hidden network/
  credential fields, and the `host: 'local'`, `port: 0` payload.
- No packaged desktop acceptance was performed in this pass.

The 2026-11-25 update also prevents the host form from submitting hidden SSH
credential drafts when switching to TIL. The native `set_host_credentials`
command rejects TIL host records. See [transport reliability](TRANSPORT_RELIABILITY_20261125.md).

## 5. Not covered

- Per-host shell arguments, environment profiles, or working-directory choice.
- Serial/RDP/VNC integration in this transport. Serial and the restricted RDP viewer
  are separate transports; VNC remains unimplemented.
- Elevated shells or shells outside the allowlist.
- Automatic shell restart after exit (reconnect is an explicit user action).
- Packaged installer, signing, and real-device acceptance.
