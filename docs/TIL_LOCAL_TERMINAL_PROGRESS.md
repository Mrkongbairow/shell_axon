# TIL Local Terminal — 2026-11-23

## 1. Status

The `TIL` host protocol is implemented as a local terminal transport:

- One explicitly user-initiated local shell per host record.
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
- **Bounded input/output**: 4096-byte input submissions, 64-entry queue, 8 KiB
  read chunks, and the same bounded output ring used by SSH PTY.
- **Lifecycle**: closing the session kills the child and drops the PTY; a
  reader failure emits an Error state and advances the generation. A normal
  shell `exit` emits an Exit state with the child's exit code.

## 3. Implementation

| File | Change |
| --- | --- |
| `src-tauri/src/session/til.rs` | PTY open, shell spawn, controller/reader threads, input/resize/close, exit handling |
| `src-tauri/src/session/manager.rs` | `connect_til_host_detailed`, actor registry, input/resize routing, disconnect/reconnect cleanup |
| `src-tauri/src/api.rs` | TIL connect branch, jump/demo rejection, isolated-trial rejection |
| `src-tauri/src/hosts/model.rs` | TIL shell allowlist/resolution, port-0 validation |
| `src/components/ConnectionManager.svelte` | TIL option, shell selector, hidden SSH/network fields |
| `src/services/tauriClient.ts`, `src/types/workspace.ts` | Host payload/response mapping (no new field) |

Dependency: `portable-pty` 0.9 (MIT).

## 4. Verification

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

## 5. Not covered

- 2026-11-25: the host form no longer submits hidden SSH credential drafts when
  switching to TIL, and `set_host_credentials` rejects TIL host records outright.
  See `docs/TRANSPORT_RELIABILITY_20261125.md`.
- Per-host shell arguments, environment profiles, or working-directory choice.
- Serial/RDP/VNC integration in this transport. Serial and the restricted RDP viewer
  are separate transports; VNC remains unimplemented.
- Elevated shells or shells outside the allowlist.
- Automatic shell restart after exit (reconnect is an explicit user action).
- Packaged installer, signing, and real-device acceptance.
