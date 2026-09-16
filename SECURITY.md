# Security Policy

## Security Model Overview & Scope

Shellaxon is designed around an isolated, defense-in-depth security model. The application architecture enforces a strict physical and logical barrier between untrusted AI suggestion sources and operating system execution primitives.

### Current Phase 1 Guarantees & Intentional Boundaries

| Domain | Phase 1 Guarantee | Non-Guarantee / Future Work |
|---|---|---|
| **AI Suggestions** | Treated as untrusted input. Formatted as literal proposals only. | No runtime inference in Phase 1 (mock data only). Prompt injection defense is bounded by policy denial. |
| **Execution Surface** | Zero process execution. Zero SSH connectivity. Safe No-Op Broker validation only. | Production executor, PTY allocation, and command dispatch are deferred to Phase 2+. |
| **Security Policy** | `SuggestOnly` mode is enforced. `shell:execute` and `file:write` are denied by default. | Automated execution (`AutoExecuteReadOnly`) is strictly blocked in Phase 1. |
| **Approval Grants** | Bound to exact canonical digest, single-use, OS-random nonce, auto-expiring. | Grants are in-memory only; not persisted across app restarts. |
| **Audit Logging** | Append-only SHA-256 hash chain with length-prefixed fields. | Tamper-evident locally; cannot prove absence of tail truncation without external notary/checkpoint. |
| **Secrets & Context** | Redacts unclosed private keys, API keys, bearer tokens, URL creds, passwords. Hard byte caps. | Heuristic regex matching; files matching `.env`, `.pem`, `.key` are completely excluded. |
| **Tauri Permissions** | Restricted to `core:default`. Strict bundled asset CSP. No shell/fs/network permissions. | IPC surface expanded only under formal architectural review. |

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
2. Send a detailed report to the security team via email at `security@shellaxon.local` (or designated private security advisory channel).
3. Include:
   - Component affected (e.g. Security Broker, Context Redactor, Tauri IPC, Frontend)
   - Step-by-step reproduction instructions or proof-of-concept
   - Potential impact analysis
4. The maintainers will acknowledge receipt within 48 hours and provide a tracking reference and remediation timeline.
