# RDP transport — threat design and v1 boundary

Status: implementation in progress (2026-11-24). This document is the required
design gate before any RDP code is enabled in the UI.

## 1. Scope

The first RDP transport is a **viewer only**:

- Direct TCP to one host:port (default 3389), no RDP gateway, no RDCleanPath,
  no UDP multitransport, no jump routing.
- TLS is mandatory. NLA/CredSSP (`PROTOCOL_HYBRID`) is required; the client does
  not request legacy Standard RDP Security and does not fall back to TLS-only.
- One desktop per session, size requested at connect time and bounded to
  800×600…1920×1200. Dynamic resize, multi-monitor, and RemoteApp are out.
- Keyboard (scan-code) and mouse (move/button/wheel) input only.
- Clipboard redirection, drive/printer/device redirection, audio, smart cards,
  and dynamic virtual channels are not enabled.
- No AI access to the RDP session: no frames, input, or credentials are passed
  to providers, and RDP sessions issue no `OperationProposal`s.

## 2. Server identity: certificate pinning

IronRDP's TLS helper deliberately disables certificate verification and returns
the peer certificate; that shape is unusable here. The client therefore performs
its own TLS upgrade with a custom `rustls` verifier and enforces identity before
any RDP or CredSSP bytes are sent.

- The pin is the **SHA-256 of the DER end-entity certificate**, stored per
  `host:port` in `rdp_certificates.json` through the existing storage envelope.
- **First use**: if no pin exists, the TLS handshake is aborted after the server
  certificate is observed. The native layer returns the fingerprint (and subject
  / not-after when parseable). A visible confirmation is required; no credential
  is transmitted on that attempt.
- **Pinned match**: the handshake proceeds. Certificate signature checks
  (`verify_tls12_signature` / `verify_tls13_signature`) still use the peer key,
  so the server must prove possession of the corresponding private key.
- **Pinned mismatch**: fail closed before RDP negotiation and before CredSSP.
  The user must explicitly remove the pin, exactly like an SSH changed host key.
- Expiry is not enforced on pinned certificates: RDP servers commonly use
  self-signed certificates, and the pin — not a CA or a date — is the identity.
  Subject and not-after are displayed for context only.
- No CA-trust mode is offered in v1. A certificate that chains to a public CA is
  not automatically trusted; it must still be pinned.

Residual risk: a user who confirms a first-use fingerprint without comparing it
out of band can pin an attacker. This is the same trust-on-first-use model as
SSH, and the fingerprint is shown in full before confirmation.

## 3. Credentials and authentication

- Username comes from the host profile. A `DOMAIN\user` username is split into
  domain + user; `user@realm` is passed as a UPN with no domain.
- Password comes from the OS credential store under the same host password key
  used by SSH. It is read in the native layer, used to build the CredSSP client,
  and never serialized into events, logs, errors, or frontend state.
- NLA is mandatory. Servers that only offer legacy TLS fail closed with an
  explicit error instead of silently downgrading.
- sspi's Negotiate package otherwise probes DNS SRV for a KDC on every CredSSP
  phase, which blocks the handshake for tens of seconds when no realm exists.
  The process sets `SSPI_KDC_URL=""` before connecting; discovery returns
  immediately and NTLM is selected. This client does not support Kerberos, so
  the empty override cannot mask a Kerberos path.
- The isolated-trial profile has an in-memory secret store, so RDP credentials
  do not survive the process. RDP remains available only when a password is
  actually configured; hardware-backed credential prompts are not implemented.

## 4. Rendering and input boundary

- The session loop owns the `DecodedImage` framebuffer in native memory. It
  never exposes the whole framebuffer to the renderer continuously.
- Damage rectangles reported by the RDP session are coalesced into a bounded
  frame message: a header (`sequence`, rect, desktop size) followed by tightly
  packed RGBA rows. Frames are pushed to the frontend over a Tauri raw-bytes
  channel (`InvokeResponseBody::Raw`), not JSON.
- Input is an explicit, generation-checked command. The renderer batches pointer
  moves and forwards key transitions by DOM `code`; the native layer maps them
  to RDP scan codes and applies state through `ironrdp-input`.
- Frame payloads and input are the same trust level as terminal output: hostile
  input. The renderer draws with `putImageData` into a bounded canvas; it does
  not eval, inject HTML, or interpret pixels as text.
- A malformed/oversized frame or input batch is rejected and terminates the
  session rather than being partially applied.

## 5. Lifecycle

- Connecting is an explicit user action. A session is registered only after the
  RDP connection sequence (including NLA) completes; first-use certificate
  failures produce an error session with a pending fingerprint challenge, not a
  phantom connected session.
- Disconnect, tab close, host deletion, and app shutdown cancel the session loop
  and drop the TCP/TLS stream. A remote-side disconnect emits a terminal-style
  lifecycle event with the reason.
- The per-session generation is re-checked before registering the actor, before
  accepting input, and when emitting terminal state, so a stale attempt cannot
  mutate a newer session.

## 6. Explicit exclusions / future work

- Clipboard, audio, drives, printers, smart cards, USB, WebAuthn redirection.
- RDP gateway, RDCleanPath, UDP transport, load balancing, auto-reconnect.
- Dynamic resize and monitor layout changes.
- Kerberos (only NTLM CredSSP is wired; no KDC network client).
- Real-server acceptance against Windows Server / Windows 10/11 RDP hosts and
  packaged desktop acceptance. In-process IronRDP server tests cover protocol
  mechanics, not Microsoft interoperability.
