# Shellaxon end-to-end test target

A disposable Linux/OpenSSH + SFTP server used to verify the real remote paths.
Everything here is a **test fixture**. Its credentials are intentionally trivial
and it binds to loopback only. Never point Shellaxon at a server you care about
while running these checks.

## Start / reset

```bash
# Build and start (loopback:2222)
docker-compose -f tests/e2e/sshd/docker-compose.yml up -d --build

# Stop but keep host keys and fixture files
docker-compose -f tests/e2e/sshd/docker-compose.yml down

# Full reset: wipes host keys, so fingerprints change on the next start
docker-compose -f tests/e2e/sshd/docker-compose.yml down -v
```

(`docker compose …` works identically where the Compose plugin is on `PATH`.)

Requires a running Docker daemon. On Windows this means Docker Desktop must be
started first; the fixture binds to `127.0.0.1:2222` and is not reachable from
the network.

Connection details:

| Field | Value |
| --- | --- |
| Host | `127.0.0.1` |
| Port | `2222` |
| Username | `shellaxon` (non-root) |
| Password | `shellaxon-e2e` |
| SFTP fixture root | `/srv/shellaxon-e2e` |

Restarting **without** `-v` keeps the host keys, which is what the known-host
pinning test needs. Restarting **with** `-v` produces new fingerprints, which is
how the changed-key rejection path is exercised.

## Automated run

Most of the manual checklist below is automated by a runner that drives the real
transport layer against this fixture:

```bash
tests/e2e/run.sh
```

The runner starts the container, waits for `sshd`, runs the integration suite in
`src-tauri/tests/e2e_docker.rs`, stops the container, and writes a timestamped
report to `tests/e2e/reports/YYYY-MM-DD-HHMM.md` containing the date, the tested
commit, the image, per-case results, raw output on failure, and the list of items
that are deliberately **not** automated.

The suite is gated so it never breaks a Docker-less `cargo test`, yet is never
skipped by default:

* fixture reachable -> the tests run (the default whenever the container is up);
* fixture down, `SHELLAXON_E2E` unset -> the tests skip with a printed reason;
* fixture down, `SHELLAXON_E2E=1` -> the tests run and fail loudly (the runner
  sets this, so a fixture that failed to start is an error, not a silent pass).

The host-key-change scenario is a three-phase dance driven by the runner: pin the
fingerprint, `down -v` to regenerate keys, then require the pinned fingerprint to
be refused.

Items that need a real desktop/webview (blank-screen, responsiveness, native
dialogs, keyring, installer) are out of scope here and belong to the real Tauri
window verification.

## Why Docker

The fixture must be rebuildable from scratch on demand and must not touch the
host machine. The container has no access to anything outside its two volumes.

## What this fixture can verify

- Password, key-file, key-content and SSH-agent authentication, plus failure
  modes (wrong password, wrong key, no agent, timeout, refusal, cancellation).
- First-use host-key trust, rejection, key change and challenge replay.
- Interactive PTY: prompt, input, `Enter`, `Backspace`, `Ctrl+C`, Unicode,
  window resize, `exit`, remote-initiated disconnect, large output, malicious
  ANSI/OSC sequences.
- SFTP: list, read, mkdir, rename, delete, upload, download, cancel, plus
  conflict, permission, Unicode-name and disconnect-mid-transfer cases.
- Process / Docker / cron inspection against a real target, including the
  "command missing" and "permission denied" paths.
- Multi-host parallelism and cross-session isolation (start a second container
  on another port with `-p 127.0.0.1:2223:22`).
- Native OS confirmation dialogs (accept and decline).

## What this fixture cannot verify

- **AI provider traffic.** Provider calls must be tested against a local
  deterministic HTTP mock. A real-provider smoke test is explicitly opt-in, must
  use a throwaway key, and must never write that key into CI logs.
- **Windows-native surfaces.** The keyring, OS dialogs, installer and uninstall
  behaviour cannot be exercised from a browser or a container; they need a real
  Windows run.
- **Production safety.** Passing here means the wiring is honest, not that the
  tool is safe against an irreplaceable server.

## Manual checklist

Run through this after any change to the SSH, PTY, SFTP, host-key or AI-context
paths. Record the date and the commit alongside the result.

### Connection lifecycle
- [ ] Connect with password → prompt appears, no blank screen.
- [ ] Connect with key file → prompt appears.
- [ ] Wrong password → visible, specific error; no green "connected" state.
- [ ] Wrong key → visible error naming the cause.
- [ ] Unreachable host / refused port / DNS failure → distinct, honest errors.
- [ ] First connection → fingerprint shown, trust requested, refusal blocks.
- [ ] Reset host keys (`down -v`, `up`) → changed key is refused, not auto-accepted.
- [ ] Disconnect → terminal reports it; no stale output after reconnect.
- [ ] Reconnect ×20 → no ghost sessions, no duplicate tabs.

### Terminal
- [ ] `Enter`, `Backspace`, `Ctrl+C`, arrow keys behave normally.
- [ ] Unicode input and output render correctly.
- [ ] Resize the window → remote `stty size` reflects the new size.
- [ ] `exit` → tab shows a clean exit, not a hang.
- [ ] Kill the container mid-session → disconnect is reported.
- [ ] `yes` for ~100 MB → UI stays responsive, memory bounded, cancel works.
- [ ] `printf '\033]0;x\007'` and other escape sequences → no local side effects.

### SFTP
- [ ] Home directory resolves from the server, not a hardcoded path.
- [ ] List / navigate / read text file.
- [ ] Binary file preview is refused or clearly marked, never injected as HTML.
- [ ] mkdir, rename, delete, upload, download each report success or failure.
- [ ] Transfer progress reflects real byte counts.
- [ ] Cancel mid-transfer → partial file cleaned up.
- [ ] Unicode filename round-trips.
- [ ] Delete a file the account cannot remove → honest permission error.
- [ ] Disconnect mid-transfer → queue cleared, no orphaned handles.

### AI assistant
- [ ] Real host opens with an empty conversation, never demo content.
- [ ] Terminal context preview shows the real, redacted text that will be sent.
- [ ] A planted `sk-…`-style secret never appears in the preview or the request.
- [ ] Switching hosts switches conversations; no cross-host bleed.
- [ ] Cancelling a stream stops tokens immediately.
- [ ] A proposed change requires the native confirmation dialog; declining
      executes nothing and is recorded in the audit log.
- [ ] An approval does not survive disconnect or reconnect.

### Workspace
- [ ] Restart the app with a saved real host → no connection attempt is made.
- [ ] Every visible button either works, is disabled with a reason, or is hidden.
- [ ] Panels collapse and restore without leaving empty columns or dead borders.
