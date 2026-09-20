# Security Policy

## Security Model Overview & Scope

Shellaxon is designed around an isolated, defense-in-depth security model. The application architecture enforces a strict physical and logical barrier between untrusted AI suggestion sources and operating system execution primitives.

### Current Guarantees & Intentional Boundaries

This table describes the implemented system. `docs/security/threat-model.md` §6 records
which of these are backed by automated tests and which rest on code inspection only.

| Domain | Guarantee | Non-Guarantee / Open Item |
|---|---|---|
| **AI Suggestions** | Treated as untrusted input. Materialized as typed, digest-bound proposals that a human must approve. Real providers are supported through a closed provider enum with fixed official endpoints. | Prompt-injection defence is bounded by policy denial and by typed capabilities, not by filtering model output. |
| **Execution Surface** | Real SSH: host-key verification, PTY channels, bounded remote exec, SFTP with atomic no-replace commits, and local (L) port forwards. Remote (R) and dynamic/SOCKS (D) forwarding are intentionally not implemented. Execution consumes typed capability data assembled natively; a model-supplied string is never executed. | Real-server acceptance has not been performed. Hardware-backed keys and code signing are not implemented. |
| **Security Policy** | `ConfirmPerOperation` with mandatory human confirmation; deny-by-default. `shell:execute` is a prohibited capability that cannot be opted into, and arbitrary shell strings are classified High or Critical. | — |
| **Approval Grants** | Bound to canonical digest, host, session, generation, endpoint and policy revision; single-use with an OS-random nonce; auto-expiring; removed on every exit path. | Grants are in-memory only and are not persisted across restarts, by design. |
| **Host Identity** | First trust is an explicit user act showing the endpoint and fingerprint in a native dialog. A changed key is refused by default. Challenges are one-shot, time-limited and endpoint-bound. Pins survive restarts and are retained when a host is deleted unless explicitly dropped. | Trust on first use is only as strong as the user's out-of-band verification. |
| **Audit Logging** | Append-only SHA-256 hash chain with length-prefixed canonical fields. Closed detail codes keep caller strings out of hashes. Host deletion records whether cleanup was complete or partial. | Tamper-evident locally; cannot prove absence of tail truncation without an external checkpoint. |
| **Secrets & Context** | Credentials exist only in the OS credential store and are never returned for display. Context sent to a provider is filtered and redacted; untrusted error text is scrubbed through the same pattern set before it reaches the user. Hard byte caps throughout. | Heuristic regex matching; novel or obfuscated credential formats may not match. |
| **Tauri Permissions** | Restricted to `core:default`. Strict bundled-asset CSP (`script-src 'self'`). No shell/fs/network permissions. Every native event payload is re-validated at runtime in TypeScript, field by field, with closed enums for discriminants. | IPC surface expands only under formal architectural review. |
| **Data Durability** | Atomic temp-file replacement. Corrupted files backed up, never silently overwritten. A file whose schema version exceeds the supported version is refused and write-protected. Unknown fields rejected. | Migration idempotency has no test yet, because no migration function exists at schema version 1. |

---

## Secure Development Rules

All contributors and implementation workers must adhere to these non-negotiable secure-development principles:

1. **Forbid Unsafe Code:** `#![forbid(unsafe_code)]` must be declared and maintained at the Rust crate root (`src-tauri/src/lib.rs` and `src-tauri/src/main.rs`). No exceptions are permitted.
2. **Deny-by-Default Capabilities:** Any new capability, action, or payload type must default to denied. Unknown actions must fail closed during deserialization and constructor validation.
3. **No String Concatenation for Digests:** Canonical hashes must use explicitly versioned, length-prefixed byte sequences with checked integer conversions (`u32::try_from`).
4. **Approval Nonce Confidentiality:** Nonce values generated for approval grants must never be serialized, returned across IPC, logged in audit events, or included in error messages. Approval grants must not implement `Serialize`/`Deserialize`.
5. **No Blind Shell Metacharacter Blacklisting:** Deny-lists of characters (`;`, `|`, `&&`) are not security boundaries. Arbitrary shell strings are unconditionally classified as High or Critical risk and denied direct execution.
6. **No Direct DOM Injection:** Never use `innerHTML`, Svelte's `{@html}`, or runtime DOM string injection. Use strict context-aware bindings.
7. **Principle of Least Privilege in Tauri:** Never add Tauri plugins or permissions for `shell`, `process`, `fs`, or `http` unless gated, audited, and strictly scoped to minimum functional requirements.

---

## Reporting a Vulnerability

We welcome responsible security disclosures. If you identify a vulnerability or security defect:

1. **Do not create a public GitHub issue.**
2. Send a detailed report to the security team via the private channel published in this repository (or a GitHub private security advisory). The contact address is a placeholder to be provided by the project owner before public release — `security@shellaxon.local` is not a live mailbox.
3. Include:
   - Component affected (e.g. Security Broker, Context Redactor, Tauri IPC, Frontend)
   - Step-by-step reproduction instructions or proof-of-concept
   - Potential impact analysis
4. The maintainers will acknowledge receipt within 48 hours and provide a tracking reference and remediation timeline.
