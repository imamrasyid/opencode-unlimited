# Architecture

How the pieces fit, which process owns which invariant, and where the state
lives. Written for someone changing the code, not for someone installing it.

## The shape

One idea drives everything: OpenCode's free allowance is metered against the
public address a request arrives from, so the way to keep working is to change
that address and carry the conversation across the change.

Everything else exists to serve that. A proxy that the client can be pointed
at, a worker that decides when the address is worth replacing, a second worker
that keeps the tunnel up, and a dashboard that shows all of it.

Four egress modes, one at a time, recorded in `lane/egress_mode.json`:

| mode | carries traffic through |
|---|---|
| `warp` | Cloudflare WARP, in TUN or isolated scope |
| `tor` | a portable Tor client, new circuit per rotation |
| `custom` | a user proxy list or a self-hosted block relay |
| `clean` | a plain WireGuard endpoint on an unrestricted country |

WARP belongs to the mode, not beside it: `warp` and `clean` need it connected,
while `tor` and `custom` need it parked in proxy mode so a system tunnel cannot
capture the route underneath. `proxy_chain.warp_op_mode_for` holds that rule and
`apply_warp_for_egress` applies it, from the dashboard and from the keeper.

The lane may move itself to Tor when WARP will not connect, and the guard may do
the same when fresh WARP addresses keep returning the same wall. Both write
`lane/auto_tor.flag` with who moved it. The keeper hands its own detour back to
WARP once a probe connects again; it never takes back a route the user picked,
and it leaves the guard's decision alone, because that one was about the
allowance rather than the tunnel.

## Processes

| process | script | responsibility |
|---|---|---|
| dashboard | `avatar_ui.py` | GUI, install and repair, task registration, service wiring |
| keeper | `warp_keeper.py` | keep WARP connected in the selected scope, host the service proxy on 41987 and the relay on 41988 |
| guard | `zen_guard.py` | watch for a quota wall, decide if a rotation is worth it, perform it |
| watchdog | `ouc_watchdog.py` | restart keeper or guard when they die or stop writing a heartbeat |

The dashboard is the only process a user starts. Keeper and guard are started
by logon task, by the `Run` key when task registration was refused (a standard
user account cannot register one), and by the dashboard at startup when it finds
neither a process nor a task. A worker that is still alive but has stopped
writing its heartbeat is restarted by the same startup check, which is the only
recovery a machine without a watchdog task has. Stopping a worker on purpose
writes `lane/workers_off.flag`, which suppresses that startup check until a start
clears it.

## Request path

There are two ways client traffic reaches the lane, and they converge on the
same dialler.

```
OpenCode client
  |
  +-- service proxy  http://127.0.0.1:41987   (env keys in service.json)
  |      zen_proxy handler -> _connect_upstream -> _open_upstream
  |
  +-- model relay    http://127.0.0.1:41988   (provider baseURL in opencode.json)
         zen_relay handler -> open_upstream -> _connect_upstream
```

`_open_upstream` is the only place that decides where a connection leaves, so
both paths inherit the same rotation, repair and fallback rules. A second
dialler would drift from those rules the first time one of them changed.

Inside `_open_upstream`, in order:

1. loopback target: dial directly
2. mode is `tor` or `custom`: the selected route owns the request, no fallthrough
3. otherwise `_open_warp_direct`:
   - isolated scope: WARP's own SOCKS5 listener on 40000
   - TUN scope: pinned edge, no local bind
   - a scope that needs a hard pin: pinned edge, bound to the tunnel address
   - strict fail-closed mode: refuse
   - Tor if a client is up
   - direct dial, recorded as a fallback so the guard does not blame the next
     wall on an address that never carried the request

## Why TUN does not bind

Binding a socket to the tunnel's local IPv6 address is how the lane used to
guarantee traffic went through WARP. It also breaks the moment WARP reconnects:
the old address is gone, `bind()` fails with `WinError 10049`, and the failure
looks identical to a dead route on every edge in the pool.

Under TUN the route already decides the source address, so the proxy connects
to the pinned Cloudflare edge without a bind. Edge pinning is what the pool is
for; the bind was never what made the tunnel work.

A scope that genuinely needs a hard pin still gets one, and `_local_address_stale`
plus `_wait_for_new_local_v6` refresh the cached address once when it does.

## Edge pool and health

`edge_pool.py` owns edge selection evidence. The lifecycle is strictly:

1. **Discover** candidates from DoH and system DNS. The fixed seed list is only
   an untrusted bootstrap set, tagged `seed`; it is never merged into the live
   discovery answer and never healthy until it is probed.
2. **Validate** each candidate in parallel (bounded workers, 5 s timeout) with
   a real TCP connect, a TLS handshake using the `opencode.ai` SNI, and an HTTP
   `/cdn-cgi/trace` request to that exact IPv6 address. A 2xx response records
   the trace status, colo, egress IP, latency, and probe time.
3. **Cache** the result atomically in `lane/edge_pool.json` with a 5 minute TTL.
   The proxy reads this cache synchronously at startup; it never blocks startup
   on discovery or probing. With no cache, startup may only use the seed list as
   a labelled bootstrap candidate.
4. **Runtime feedback** records dial successes, dial failures, and stream resets
   per edge. A failed edge cools down for 2 minutes and is skipped by the proxy
   and by `summary()`, without rewriting its validated status.

Validation is gated on the active route: it runs only when egress is `warp` or
`clean`, the WARP scope is not `isolated`, and `get_warp_local_v6()` reports a
live TUN address. When the gate is closed nothing is probed, no edge is marked
bad, and the existing cache is left untouched. Isolated WARP uses its own SOCKS
listener on 40000, and Tor/custom routes do not pin Cloudflare edges at all.

`_WarpState` picks the active edge and failover list from the validated healthy
pool. Re-roll and a prefix change select from the healthy cache and request a
background refresh; the proxy also runs a periodic refresh thread that adopts a
new healthy pool without overriding an explicit pin. The dashboard exposes the
same summary as `lane.edge_health`, and `doctor.py` prints the cache health,
failing/seed edges, and current edge from the same JSON file.

## Rotation

A wall is a response that says the free allowance is spent. Two sources, both
checked every poll:

- `zen_relay` sees the status and body, so it writes `lane/relay_wall.json`
- the guard reads new bytes of `~/.local/share/opencode/log/opencode.log` for
  patterns the relay never saw

When a wall lands, `_note_wall` classifies it before anything moves:

| observation | meaning | action |
|---|---|---|
| wall within `REWALL_SECONDS` of a confirmed new address | that address did not help | count a failed hop |
| wall right after a fallback dial | the request never used the new address | do not count it |
| wall on a fresh account | the account is the budget | switch account, no reconnect |
| repeated confirmed walls | the allowance ignores the address | move to Tor, else take a breather |

Rotation itself is destructive: reconnecting WARP tears down the adapter and
resets every live socket. So `_rotation_blocked` gates it:

- a pause holds everything
- a live stream holds a `warp`/`clean` rotation for up to `QUIET_MAX_WAIT`
- a wall is urgent: the stream it interrupted is already dead, so the swap
  happens now instead of waiting for quiet

Timings are deliberately short, because a rotation takes seconds and a client
retrying into a dead route looks like an outage:

| constant | value | why |
|---|---|---|
| `POLL_SECONDS` | 10 | how often the guard looks |
| `COOLDOWN_SECONDS` | 25 | floor between hops |
| `QUIET_SECONDS` | 12 | log quiet enough to mean no stream |
| `QUIET_MAX_WAIT` | 40 | cap on waiting for quiet |
| `ROTATION_RETRY_SECONDS` | 90 | hold after a hop that could not be confirmed |
| `FREE_WALL_BREATHER` | 20 min | rest when the allowance follows neither address nor Tor |

## Client config lifecycle

The lane is a transport. When it is off, the client has to be exactly as it
was, or the machine is left pointing at a closed port and the only way back is
deleting a config file by hand.

Two files are touched, and both have a way back:

- `service.json` gets `HTTPS_PROXY`/`HTTP_PROXY` on 41987 and a loopback
  `NO_PROXY`. Removing them restores direct egress. Unrelated keys, including
  the service password, are preserved.
- `opencode.json` can have a provider `baseURL` pointing at 41988. Before the
  first wire the original provider entry is copied to `lane/client_patch.json`,
  and `unwire_client` puts it back. A config that was never wired is not
  rewritten at all.

`unwire_client` runs when the service proxy is switched off, when the dashboard
exits, and at dashboard startup when nothing is listening on the relay port.
The startup pass also clears an address written by an older build that kept no
snapshot: any provider `baseURL` on one of our own loopback ports is ours to
remove, and nothing else in the client listens there.

## State

Everything lives under one root so an uninstall can find all of it.

| path | contents |
|---|---|
| `guard/state.json` | offset into the client log, hop history, blacklist, latches |
| `guard/guard.log`, `guard/heartbeat.txt` | rotation history, liveness |
| `keeper/keeper.log` | tunnel and listener history |
| `lane/egress_mode.json` | active mode and its options |
| `lane/proxy_status.json` | live tunnel count, recent events, last error |
| `lane/relay_wall.json` | last wall the relay saw |
| `lane/edge_pool.json` | validated edge health cache, probe metrics, runtime feedback |
| `lane/edge_override.txt`, `lane/edge_reroll` | pinned edge preference and manual re-roll trigger |
| `lane/last_edge.txt` | edge the proxy last pinned |
| `lane/client_patch.json` | provider entry as it was before the first wire |
| `lane/workers_off.flag` | user stopped the lane on purpose |
| `keeper.pause` | lease written while a rotation is in progress |
| `scripts/` | deployed copies of `src/*.py` the workers import |
| `bin/` | CLI shims on PATH |

Deployment copies each module through a temp file and a replace, so a worker
never imports a half-written file. Nothing runs during the swap.

## Invariants

1. One dialler. Every outbound path goes through `_connect_upstream`.
2. A rotation never lands on a stream unless the wall already killed it.
3. Bind a local address only when the scope needs a hard pin.
4. A client config that the lane changed is changed back.
5. State is per user, under one root, read fresh each poll. No in-memory truth
   that survives a restart.
6. A failure is recorded where a human can read it: `proxy.log`, `guard.log`,
   `relay.log`, `proxy_status.json`.
7. Fallback dials are recorded, because a wall measured over a fallback says
   nothing about the address the lane is rotating.
8. Seeds are bootstrap candidates, never trusted edges. Only a successful
   TCP+TLS `/cdn-cgi/trace` probe places an edge in the healthy pool.
9. Validation and negative runtime feedback are gated on a healthy WARP TUN
   route; an unhealthy tunnel or isolated/side route never poisons the cache.

## Failure modes

| symptom | cause | where it is handled |
|---|---|---|
| client cannot reach any model with the lane off | provider or service proxy left wired | `unwire_client`, startup restore |
| `WinError 10049` on every request | binding a replaced tunnel address | `_open_pinned_any(bind_local=False)` |
| `Endpoint is unavailable` in the client | dial failed during the reconnect gap | `_connect_with_retry`, `RETRY_BUDGET_SECONDS` |
| nothing rotates at all | no worker process and no logon task | startup ensure, watchdog |
| rotation never happens while browsing | a hot log keeps the quiet window open | quiet cap, urgent wall path |
| lane parks for hours | waiting for the UTC reset after a wall | bounded breather instead |
| no recovery after permissions change | mutex still held by a dead process | `is_mutex_held` checks and kill paths |
| pinned edge black-holes every request | dead seed or expired edge kept forever | `edge_pool.py` probe, TTL cache, runtime cooldown |
| edge health suddenly all red while tunnel flaps | probing/counting failures without a live WARP route | `health_gate()` pauses validation and negative feedback |

## Tests

`python -m unittest discover -s tests` runs the suite. The tests that matter
for this document:

- `test_relay_route.py` covers the wire and unwire round trip, the missing
  snapshot case, and a config that must not be touched
- `test_reliability.py` covers edge failover, the bind-free TUN path, and the
  free-wall latch
- `test_edge_pool.py` covers discovery/validation, the WARP health gate, TTL
  cache, runtime feedback, proxy/UI integration, and doctor output
- `test_egress_modes.py` covers mode ownership and the keeper's drift handling
- `test_guard_pause.py` covers what blocks a rotation and what does not

## Where to change what

| change | file |
|---|---|
| a new egress mode | `proxy_chain.py`, then `_open_upstream` |
| how a connection is dialled | `zen_proxy.py` |
| edge discovery, validation, health cache | `edge_pool.py` |
| when a wall triggers work | `zen_guard.py` |
| what the client is told at the transport | `zen_relay.py` |
| install, tasks, service wiring | `avatar_ui.py` |
| dashboard markup | `src/ui/index.html` |
