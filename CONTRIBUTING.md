# Contributing to Shellaxon

Thanks for your interest. Shellaxon is still in trial use, so the most
useful contributions right now are bug reports with reproduction steps,
documentation fixes, and small, well-scoped pull requests.

## Ground rules

- **AI output never carries execution authority.** Any change that lets a
  model run, approve, or bypass a mutating operation without per-operation
  human confirmation in the native review flow will not be merged.
- **Credentials stay in the native layer.** Passwords and API keys must
  never reach the frontend, logs, exports, or test fixtures.
- **Fail closed.** When a capability, server feature, or key check is
  unavailable, surface an honest error instead of a fallback that
  pretends success.
- Please read `SECURITY.md` before reporting anything security-related,
  and do not open public issues for vulnerabilities.

## Development setup

Prerequisites: Rust (stable), Node.js, and the Tauri 2 system
dependencies for your platform.

```bash
npm install
npm run tauri:dev     # run the desktop app in development
```

## Checks before opening a pull request

```bash
npm test              # Vitest (frontend)
npm run check         # svelte-check
npm run build         # frontend production build
cargo test --locked --manifest-path src-tauri/Cargo.toml
```

Please make sure these pass, and mention in the pull request what you
ran and on which platform. If you touched SSH/SFTP behaviour, say
whether you tested against a real host or only the built-in Demo
workflow — both are useful, we just want to know which.

## Issues and pull requests

- Search existing issues first; include your OS, how you built or
  obtained the app, and the smallest reproduction you can manage.
- Keep pull requests focused: one fix or feature per PR, with tests
  where the change is testable.
- Never include real hostnames, IPs, usernames, passwords, or API keys
  in issues, screenshots, logs, or fixtures. Use the Demo workflow or a
  throwaway host for examples.

## License

By contributing, you agree that your contributions are licensed under
the Apache-2.0 license, the same license as the project.
