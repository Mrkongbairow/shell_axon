# RDP transport — v1 delivery (2026-11-24)

## 1. Status

A direct RDP viewer is implemented and wired end to end. It is deliberately
narrow: one pinned TLS connection with mandatory NLA, one desktop, and
keyboard/mouse input. The security design is in
[`docs/security/rdp-threat-design.md`](security/rdp-threat-design.md).

| Capability | Status |
| --- | --- |
| Direct TCP RDP (default 3389) | Implemented |
| SHA-256 certificate pinning (TOFU + fail-closed change) | Implemented |
| NLA / CredSSP (NTLM, password) | Implemented |
| Desktop bitmap rendering to a canvas | Implemented |
| Keyboard / mouse / wheel input | Implemented |
| Clipboard, audio, drives, printers, smart cards | Not enabled |
| RDP gateway, RDCleanPath, UDP transport, Kerberos | Not implemented |
| Dynamic resize / multi-monitor / RemoteApp | Not implemented |

## 2. Native implementation

- `src-tauri/src/session/rdp_cert.rs`
  - `rdp_certificates.json` persisted through the shared storage envelope.
  - Pin = lowercase hex SHA-256 of the DER end-entity certificate, scoped by
    `host:port` and bounded to 1000 pins.
  - `verify` never overwrites a mismatched pin; `trust` refuses to replace one.
- `src-tauri/src/session/rdp.rs`
  - Dependency note: `ironrdp-*` is pinned to the 0.6/0.5 generation and `picky` to
    `7.0.0-rc.15`. Current IronRDP releases pin pre-release `pkcs1`/`rsa`/`ecdsa`
    versions that cannot coexist with `russh 0.60.3`'s crypto versions. Upgrading
    either side requires re-resolving that conflict, not just bumping versions.
  - Custom `rustls` verifier enforces the pin **inside** the TLS handshake, before
    RDP negotiation or CredSSP. Signature verification still uses the peer key.
  - First use aborts the handshake and returns the observed fingerprint; no
    password is transmitted on that attempt.
  - NLA is mandatory (`enable_tls = false`, `enable_credssp = true`). Legacy TLS
    and Standard RDP Security are never negotiated.
  - The NEGO cookie is a fixed `shellaxon` value so the account name does not
    leak before TLS.
  - IronRDP's session state is not `Send`; the connection and session loop run on
    a dedicated thread with a single-threaded runtime. Only the `Send` handle
    crosses back.
  - Damage rectangles are coalesced and encoded as a 20-byte header plus tightly
    packed RGBA rows; frames are pushed over a Tauri raw-bytes channel.
  - Input is a generation-checked batch; DOM `KeyboardEvent.code` is mapped to
    PC/AT set-1 scan codes, and unknown keys are dropped instead of guessed.
- `SessionManager`
  - `connect_rdp_host_detailed` registers the session only after NLA succeeds.
  - Certificate first use creates the same explicit fingerprint challenge used by
    SSH, with `key_type = x509-sha256`; confirmation persists into the RDP store,
    never the SSH known-hosts store.
  - `send_rdp_input` checks session status + generation and the actor generation.
  - Terminal text input and terminal resize reject RDP sessions.
  - Disconnect, tab close, and reconnect cleanup cancel the RDP actor. A
    handshake carries a frontend connect sequence; cancellation records a
    per-host watermark so a task Tauri has not polled yet never dials, and a
    late connected result is explicitly closed instead of orphaned.
- API / frontend
  - `connect_rdp_session` accepts a raw `Channel` and bounded desktop size;
    `send_rdp_input`, `list_rdp_certificates`, `remove_rdp_certificate` are
    registered.
  - `RdpViewer.svelte` renders frames with `putImageData`, batches input per
    animation frame, releases held keys on blur, and scales coordinates from the
    displayed canvas back to the desktop.
  - Input is bound to the owning `(sessionId, generation)`: switching desktops
    drops queued events, and keys already dispatched receive their release event
    on the original session only. Input ownership and send ordering are shared
    across viewer instances, so a rebuilt viewer re-presses keys that are still
    held and a late release cannot overtake new input. Only presses already
    dispatched to the desktop are replayed; a key still queued when the old
    viewer closed is not sent.
  - A late connect request is rejected before it can replace the pending token,
    advance the generation, or return another attempt's connected session. The
    newest-sequence check and pending registration share one lock.
  - Old-session cleanup is bound to its connect attempt and to the session id it
    saw, so a stale cleanup cannot close a session published by a newer one.
  - The frontend keeps an RGBA desktop snapshot per host. Listeners may register
    before the native connect returns, and reopening a tab replays the
    accumulated desktop instead of waiting for the next damage rectangle.
  - TCP connect, TLS, CredSSP and RDP finalization share one 20-second
    `RDP_CONNECT_TIMEOUT`; a stalled peer is closed on deadline and a dropped
    caller cancels the connect future.
  - Certificate `trust`/`remove` write the candidate map to disk first and only
    then swap memory; a failed write returns an error and keeps the old record.
  - The host form enables RDP, forces password auth, disables demo mode, and no
    longer offers jump routing for it.
  - Settings lists and un-pins RDP certificates through a native confirmation.
    Removal requires the fingerprint shown in the dialog, preventing a silent
    delete if the pin changed in the meantime.

## 3. Verification

- `cargo fmt --check`: exit 0.
- `cargo clippy --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --locked`: **837 lib passed, 8 ignored; e2e_docker 29 passed**.
- In-process RDP fixture (`ironrdp-server 0.7`, self-signed rcgen certificate,
  hybrid/NLA, exact-match credentials) proves:
  - first use returns the exact certificate SHA-256 and sends no input;
  - a preloaded wrong pin is rejected as `CertificateChanged`;
  - after trust, NLA completes, a 2×2 BGRX bitmap update arrives as the expected
    RGBA frame with desktop dimensions, a `KeyA` press reaches the server as scan
    code 30, a pointer move reaches it at (10, 20), and closing emits a
    disconnected state;
  - a stalled negotiation times out and the client socket is closed;
  - a blocked certificate write leaves the last persisted pin intact.
- Frontend: **67 files / 1040 tests passed** (`--maxWorkers=8`); `svelte-check`
  0 errors/0 warnings;
  `npm run build` succeeded. New tests cover pre-connect frame delivery,
  accumulated-damage replay on reopen, queued/dispatched input ownership across
  desktop switches, and certificate/forwarding reliability.
- No real Microsoft RDP server, packaged desktop, or network capture was used.

## 4. Known limits / follow-up

- Real Windows Server / Windows 10/11 RDP acceptance is outstanding. The fixture
  proves the protocol path, not Microsoft interoperability.
- Only NTLM CredSSP is wired. Kerberos requires a KDC client and remains out.
- Bitmap codecs are intentionally empty: this IronRDP generation's RemoteFX path
  panics on frames, and raw bitmaps are sufficient for the bounded desktop.
- No dynamic resize: the desktop size is requested at connect time (800×600 …
  1920×1200).
- No clipboard/audio/drive redirection; those need separate threat design.
- RDP sessions are excluded from AI context and terminal text input.
