# SSH Jump Chains — 2026-11-23

## 1. Status

SSH jump routing now supports chains of up to `MAX_JUMP_HOPS = 8`, nearest hop
first. A target can use jump B, B can use jump C, and so on; each hop is a normal
SSH host with its own credentials and host-key pin.

The previous single-hop restriction is removed from both the jump-link editor and
the connection path.

## 2. Routing model

```
client -> C (farthest, direct) -> B (via C) -> target (via B)
```

- The farthest hop is connected directly with the normal SSH path.
- For each nearer hop, the client opens `direct-tcpip` through the previous hop
  and runs that hop's full SSH handshake over the channel.
- The target handshake runs over the nearest hop's channel.
- Each hop's key is stored under its own `(host, port)` known-hosts entry; the
  target's key is never substituted by a hop's key.

## 3. Safety bounds

- **Cycle rejection at write time**: `JumpLinkStore::set` follows the existing
  upstream links and rejects a link that reaches the host being edited.
- **Resolution bound**: `chain_ids_for` independently rejects cycles and chains
  longer than 8 hops, covering hand-edited/older link files.
- **Duplicate-host rejection** at connect time.
- **Fail-closed trust**: if any hop requires first-use trust or reports a changed
  key, the connection fails before target authentication and all upstream
  sessions opened for the attempt are torn down.
- **Cascading teardown**: disconnecting the target recursively disconnects every
  upstream hop; session IDs are namespaced per target
  (`sess-…#jump-1`, `…#jump-2`) so hops are not shared between targets.
- **Isolated trial**: the Agent-auth policy is checked for every hop, not only
  the immediate jump.

## 4. Verification

- `JumpLinkStore` tests cover chain resolution, write-time cycle rejection, and
  over-deep graph rejection.
- `test_multi_hop_chain_routes_and_tears_down` uses three real in-process SSH
  fixtures (target + two jump hosts) to prove:
  - the target handshake traverses both `direct-tcpip` hops;
  - `exec_bounded` reaches the target through the chain;
  - both hop handles and the upstream map exist;
  - disconnecting the target removes all three sessions.
- Existing single-hop positive, mismatch, panic, and timeout teardown suites
  remain unchanged and pass.
- Full Rust suite: **813 lib passed, 8 ignored; e2e_docker 29 passed**.
  Frontend: **58 files / 1014 tests passed**, `svelte-check` 0 errors/0 warnings;
  `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings`
  exit 0.

## 5. Not covered

- Multi-hop through non-SSH transports (Serial/TIL are local and reject jumps).
- Per-hop timeout budget multiplication beyond each hop's configured transport
  timeout.
- Host-key trust-on-first-use is still an explicit per-host action; chains do not
  provide a batch trust flow.
- Real-server campaign and packaged desktop acceptance.
