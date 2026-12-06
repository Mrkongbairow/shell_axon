# Remote (R) Port Forwarding Threat Design

> Status: implemented under the restricted scope below (2026-11-20).
> This document is the separate threat design that previously gated remote forwarding.

## 1. Definition and direction

Remote forwarding asks the **SSH server** to listen on a remote address and, for every
accepted connection, open a `forwarded-tcpip` channel back to this client. The client
then connects to a local target and relays bytes.

```
remote peer -> sshd listener -> forwarded-tcpip channel -> Shellaxon -> local target
```

This is the opposite direction from local (L) forwarding and is a different risk class:
a process on the remote host can reach a service on the user's machine.

## 2. Decision

Remote forwarding is enabled **only** in a minimal, fixed shape:

| Element | Allowed value | Enforcement |
| --- | --- | --- |
| Remote listen address | `127.0.0.1` only | Native request hard-codes it; no UI field |
| Remote listen port | `1024..65535` | Existing rule validation |
| Local target | `127.0.0.1:<1..65535>` only | Native validation; non-loopback targets rejected |
| Rule owner | Host only | Persisted definitions reject `reservation` |
| Session authority | Live, host-key-verified SSH session | Handle + generation checks |
| Start | Explicit per-rule user action | No auto-start on connect/restart |
| AI proposals | Not accepted | Forwarding is not a `Capability`; AI cannot start it |
| Concurrent connections | 32 per rule | Existing `MAX_ACTIVE_CONNECTIONS` |
| Idle timeout | 300 s | Existing `IDLE_TIMEOUT_SECS` |
| Rule count | 64 | Existing `MAX_PORT_FORWARDS` |

`GatewayPorts`-style wildcard binding, remote Unix sockets, port `0` allocation, and
dynamic remote targets are out of scope.

## 3. Threat model

### Assets

- Local loopback services on the user's machine (databases, admin panels, development servers).
- SSH session authority and the user's trust in the remote server.
- The application's audit and UI truthfulness (no phantom listeners).

### Actors

- **Remote local user/process**: can connect to the server's `127.0.0.1:<port>`.
- **Compromised or malicious SSH server**: controls whether and where it listens, and can
  open forwarded channels at will.
- **Local unprivileged process**: cannot start a rule by itself; it would need the user's
  explicit action in the desktop UI.

### Trust boundaries

- The frontend is untrusted presentation code; it cannot manufacture a remote-forward
  start or substitute the target.
- The SSH server is trusted for transport integrity but **not** trusted to honor the
  loopback bind. A server that ignores the address can widen exposure; that residual risk
  is accepted only because the user explicitly requested a rule against that host.
- The local target is a loopback service chosen by the user; the rule does not proxy to
  arbitrary LAN or internet destinations.

## 4. Required controls

1. **Native-only shape**: the client always requests `tcpip_forward("127.0.0.1", port)`.
   There is no IPC parameter for the remote bind address.
2. **Loopback-only target**: `remote_target` must parse as `127.0.0.1:<port>`; hostnames,
   `0.0.0.0`, IPv6, and private-LAN addresses are rejected.
3. **Host-only lifecycle**: like dynamic forwarding, remote rules require a live session,
   bind the authoritative `session_generation`, and are not available as offline
   reservations.
4. **Success is conditional**: a rule is reported active only after `tcpip_forward`
   succeeds. A server denial is surfaced as an error and no listener state is published.
5. **Teardown propagates**: stop/delete/disconnect sets the rule cancel flag, removes the
   routing entry (new forwarded channels are refused), and best-effort calls
   `cancel_tcpip_forward`. If the SSH connection dies first, the remote listener dies with
   it.
6. **Channel admission**: an incoming `forwarded-tcpip` channel is accepted only when its
   connected address is `127.0.0.1` and its port matches an active, non-cancelled rule;
   otherwise the channel is closed without connecting anywhere.
7. **Bounded resources**: per-rule connection cap, idle timeout, byte counters, and rule cap
   apply exactly as for local forwarding.
8. **Honest UI**: the panel labels remote rules as `Remote (R)`, shows the remote listen
   port and loopback-only local target, and displays the residual-risk warning before save.

## 5. Failure modes

| Condition | Behaviour |
| --- | --- |
| Server denies `tcpip_forward` or does not support it | Start fails; no rule is published |
| Server reports a connected address other than `127.0.0.1` | Channel closed; nothing is dialled |
| Local target refuses the connection | Channel closed; server-side client sees EOF |
| Session disconnects/reconnects | Rule cancel + route removal; remote listener ends with the session |
| Rule stopped | Remote forwarding cancelled; route removed immediately |
| Cancel request fails | Local route is already removed; the remote listener disappears when the SSH connection closes |

## 6. Residual risks

- A malicious SSH server can bind a wider address than requested. The user must still
  explicitly start the rule against that host; local exposure remains limited to a single
  loopback target.
- Any process on the remote host that can reach the requested loopback port can reach the
  local target while the rule is active.
- The app cannot verify that a remote service is the intended one; the user chooses the
  target.
- This design does not add a broker approval prompt because forwarding is user-initiated
  and not AI-proposable; the UI warning and explicit start action are the consent record.

## 7. Verification requirements

- Native validation rejects non-loopback targets, reservations, and missing sessions.
- A real in-process SSH fixture implements `tcpip_forward` and opens a `forwarded-tcpip`
  channel, proving bytes flow remote -> client -> local target.
- Stopping the rule releases the remote listener.
- Frontend tests prove the Remote option renders the warning, pins the loopback target,
  sends the correct IPC shape, and cannot be combined with a reservation.

## 8. Out of scope

- Remote dynamic forwarding, remote Unix-domain sockets, `GatewayPorts` wildcard binds.
- Automatic re-establishment after reconnect.
- Using AI output to create or start a remote-forward rule.
