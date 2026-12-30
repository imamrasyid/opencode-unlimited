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
`apply_warp_for_egress` applies it, from the dashboard and from the keeper. A
WARP running mode pinned by the Cloudflare WARP client itself
(`consumer_overrides`) is not written over; the keeper aligns the saved scope
once instead of turning every tick into a reconnect loop.

The lane may move itself to Tor when WARP will not connect, and the guard may do
the same when fresh WARP addresses keep returning the same wall. Both write
`lane/auto_tor.flag` with who moved it. The keeper hands its own detour back to
WARP once a probe connects again; it never takes back a route the user picked,
and it leaves the guard's decision alone, because that one was about the
allowance rather than the tunnel.

## Processes

| process | script | responsibility |
|---|---|---|
| dashboard | `avatar_ui.py` | GUI, install and repair, task registration, service wiring, health panel, auto-repair, action lock |
| keeper | `warp_keeper.py` | keep WARP connected in the selected scope, host the service proxy on 41987 and the model relay on 41988, sync the desktop copy patch |
| guard | `zen_guard.py` | watch for a quota wall, track wall generations, decide if a rotation is worth it, perform it, dispatch verified auto-resume |
| watchdog | `ouc_watchdog.py` | restart keeper or guard when they die or stop writing a heartbeat, then verify the restart |

Keeper and guard are started by logon task, by the `Run` key when task
registration was refused (a standard user account cannot register one), and by
the dashboard at startup when it finds neither a process nor a task. A worker
that is still alive but has stopped writing its heartbeat is restarted by the
same startup check, which is the only recovery a machine without a watchdog
task has. Stopping the keeper on purpose writes `lane/workers_off.flag`, which
suppresses that startup check and watchdog recovery until a start clears it;
stopping either worker disables its logon task first so recovery tasks cannot
bring it back.

### Concurrency, atomic state, and locking

Shared state is never written in place. `ouc_common.atomic_write_text` writes a
same-directory temp file, fsyncs, and replaces the target; `file_lock` is a
reentrant-per-thread cross-process lock (`msvcrt` on Windows, `flock` elsewhere)
used by the modules that read-modify-write shared files. `append_log`
serializes rotation and append across threads and processes under a sibling
`<log>.lock` and rotates any log over 1 MiB before appending. Specific owners:

- **Guard state** (`guard/state.json` + `.lock`): read-modify-write and atomic
  save for the whole poll; a corrupt state file is reset with its log offset
  advanced to the current end of the client log rather than replayed.
- **Keeper pause lease** (`keeper.pause` + `.lock`): holds `until`, `reason`,
  `pid`, and a per-rotation `token`. Nested pause contexts on the same thread
  reuse the lease; cleanup only removes the file when its token still matches
  and the owner is the same process/thread. `is_keeper_paused` cleans expired
  leases under the lock after verifying the token, so a stale file cannot block
  requests forever.
- **Edge cache** (`lane/edge_pool.json` + `.lock`): cross-process lock with a
  10 s polling timeout on Windows and atomic save from unique temp files.
- **Desktop brand** (`desktop/` + `brand.lock`): lock, temp replace, and
  read-back verification before swapping the archive.
- **Relay/client config**: `opencode.json`, `client_patch.json`,
  `relay_wall.json`, and `relay_budget.json` are written atomically.
- **Dashboard actions**: hop, deep reset, and other setup actions take a
  non-blocking action lock so two rotations cannot race each other; the WebView
  API is guarded by a per-launch token injected into the page.

### Watchdog and auto-repair

The watchdog runs from a one-minute task. A worker is considered fresh only
when its mutex is held and its heartbeat is at most `STALE_SECONDS` (240 s) old.
It skips missing or disabled tasks and exits quietly while `workers_off.flag`
exists. If the mutex is still held by a wedged worker, it kills only a
`python.exe`/`pythonw.exe` whose command line points at
`.../opencode-unlimited/scripts/<worker script>` or carries the matching
`--worker <name>` flag, starts the worker through its existing task, then
verifies the restarted worker holds its mutex and writes a fresh heartbeat
(10 attempts, 1 s apart) instead of trusting `schtasks` exit status. Actions
go to `lane/watchdog.log`.

Auto-Repair runs inside the dashboard, enabled by default
(`lane/auto_repair.json`), logging actions to `lane/auto_repair.log`. It starts
after a 20 s startup delay and ticks every 25 s. It never switches the selected
egress mode, clears chats, restarts OpenCode, or deletes a healthy WARP
registration; it skips when the shared action lock is busy, and `start_keeper`
runs only while `keeper_running` or `task_enabled(TASK_KEEPER)` is true. On
WARP/Clean mode a failed probe triggers a rotation within that mode;
`repair_warp` resets keys and reconnects only when the fallback has stayed
active over 10 minutes and `errors_5m >= 4`. A sliding one-hour window caps it
at 6 actions, with per-action cooldowns:

| action | trigger | cooldown |
|---|---|---|
| `start_keeper` | service proxy is wired but not listening and keeper is allowed (`keeper_running` or keeper task enabled) | 120 s |
| `restart_keeper` | keeper heartbeat is stale or missing | 600 s |
| `connect_warp` | WARP is disconnected in `warp`/`clean` mode | 180 s |
| `hop` | local proxy probe cannot reach `opencode.ai` | 300 s |
| `repair_warp` | proxy probe fails, fallback is active over 10 min, and `errors_5m >= 4` | 900 s |

At startup the dashboard also restarts a keeper or guard whose mutex is still
held but whose heartbeat is stale (`_restart_if_wedged`), rather than leaving a
dead process blocking the logon task.

### Dashboard

`src/ui/index.html` exposes the Protection controls (Keeper, Zen Guard, Desktop
App Proxy, Firewall kill-switch, Strict fail-closed, Auto-Resume, Auto-Repair,
Auto-start) and a Maintenance menu (Deep reset identity, Fix WARP/reset keys,
Fix port conflict, Install / repair system, Open data folder, Copy diagnostics,
Uninstall). The health panel offers one-click fixes and **Fix everything**. Log
tabs tail Guard, Keeper, OpenCode, Proxy, and Blacklist state. Proxy credentials
are redacted before reaching the UI, logs, or diagnostics; the Copy button has a
clipboard fallback for WebView2 setups where the async clipboard rejects.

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

`_connect_upstream` is the retry/repair wrapper around `_open_upstream`. While a
fresh `keeper.pause` rotation is in progress it holds the request for up to
`ROTATION_HOLD_SECONDS` (30 s) instead of dialling into the gap. It attempts
`_repair_warp_tunnel` at most once per request, only when no other tunnel is
active and no rotation is in progress; the repair is limited to one attempt per
20 s, checks the isolated listener on port 40000 or a connected WARP tunnel
with a local IPv6 address, repairs a missing registration, forces WireGuard,
sets the scope, reconnects, and waits up to 6 s. After a successful repair the
request retries within `RETRY_BUDGET_SECONDS` (12 s); a failed repair fails fast
rather than stalling every request.

Inside `_open_upstream`, in order:

1. loopback target: dial directly
2. mode is `tor` or `custom`: `open_multi_egress_upstream` owns the request;
   a Tor circuit is renewed once, a failing custom node advances through the
   pool, and there is no fallthrough to WARP or a direct dial even without
   strict mode
3. otherwise `_open_warp_direct`:
   - non-strict and a `keeper.pause` file exists: try a warm Tor SOCKS5 standby
     and mark the request as a fallback if it connects
   - isolated scope: WARP's own SOCKS5 listener `127.0.0.1:40000` for every
     host; strict mode raises `ConnectionRefusedError` on failure
   - TUN scope, OpenCode hosts (and `PINNED_HOSTS`): pinned edge from the
     validated pool with `bind_local=False`; strict mode raises on failure,
     non-strict tries the isolated SOCKS listener on 40000
   - TUN scope, other hosts: the TUN route directly, but only while
     `edge_pool.health_gate()` is healthy; strict mode raises on an unhealthy
     gate or connect failure
   - strict fail-closed mode: refuse before any fallback
   - Tor if a client is up; `fallback.flag` is recorded
   - OpenCode host last-resort direct pinned edge, then direct dual-stack dial;
     both record `fallback.flag` so the guard does not blame the next wall on an
     address that never carried the request

The non-strict direct fallback is allowed only for `warp`/`clean`; a strict
mode or a Tor/custom route fails closed instead. `_open_warp_direct` uses a
health gate check for non-OpenCode TUN traffic so an unhealthy tunnel cannot
leak non-OpenCode destinations out of the tunnel silently.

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
3. **Cache** the result atomically in `lane/edge_pool.json` with a 5 minute TTL,
   under a cross-process lock (`edge_pool.json.lock`, 10 s polling timeout on
   Windows, `flock` elsewhere) and a unique same-directory temp file. The proxy
   reads this cache synchronously at startup; it never blocks startup on
   discovery or probing. With no cache, startup may only use the seed list as a
   labelled bootstrap candidate. `validated_pool()` prefers fresh validated
   edges, then stale validated edges, and only falls back to seeds through
   `bootstrap_pool()`.
4. **Runtime feedback** records dial successes, dial failures, and stream resets
   per edge. A failed edge cools down for 2 minutes and is skipped by the proxy
   and by `summary()`, without rewriting its validated status. Negative
   feedback is written under the same cross-process lock.

Validation is gated on the active route: it runs only when egress is `warp` or
`clean`, the WARP scope is not `isolated`, and `get_warp_local_v6()` reports a
live TUN address. When the gate is closed nothing is probed, no edge is marked
bad, and the existing cache is left untouched. The same `health_gate()` is
consulted before dialling non-OpenCode hosts in TUN scope. Isolated WARP uses
its own SOCKS listener on 40000, and Tor/custom routes do not pin Cloudflare
edges at all.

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
  atomically
- the guard reads new bytes of `~/.local/share/opencode/log/opencode.log` for
  patterns the relay never saw

Each new source wall bumps `wall_generation` and sets `wall_pending` (plus
`wall_seen`). `wall_generation` also bumps when the startup rescue queues chats
left on a wall before the guard started. Only a confirmed rotation (a changed
Tor exit, a custom node that passed verification, or a new WARP `/64`) stamps
`handled_wall_generation`; an already handled wall is then closed without
inventing a `resumed` stamp for chats that were not sent a `continue`.

When a wall lands, `_note_wall` classifies it before anything moves:

| observation | meaning | action |
|---|---|---|
| wall within `REWALL_SECONDS` of a confirmed new address on `warp`/`clean` | that address did not help | count a failed hop |
| wall right after a fallback dial (within ±5 s of `fallback.flag`) | the request never used the new address | do not count it |
| wall on a fresh account | the account is the budget | switch account, no reconnect |
| two confirmed fresh walls on WARP/Clean | the allowance follows neither address nor Tor | move to Tor if reachable, else take the 20 min breather |
| wall on Tor/custom within `REWALL_SECONDS` of a new exit | that exit was already spent | mark the Tor exit burnt, rotate; never count against WARP's failed-hop latch |
| four fast walls in a row on Tor/custom | the allowance is not following exits | take the 2 min `FAST_WALL_BREATHER` |
| two failed or same-`/64` hops in a row | address could not be replaced | back off 2 min (`FAILED_HOPS_MAX`, `BACKOFF_SECONDS`); a rotation that yields no new IPv6 retries after 90 s |

Rotation itself is destructive: reconnecting WARP tears down the adapter and
resets every live socket. So `_rotation_blocked` gates it:

- a pause holds everything
- a live stream holds a `warp`/`clean` rotation for up to `QUIET_MAX_WAIT`
- a wall is urgent: the stream it interrupted is already dead, so the swap
  happens now instead of waiting for quiet

A rotation ending on the same `/64` is not a new address: it does not send
`continue`; the first such result leaves the chat paused, and the second in a row
starts the 2 min backoff. A successful WARP rotation schedules an edge re-roll
(`lane/edge_reroll`).

Timings are deliberately short, because a rotation takes seconds and a client
retrying into a dead route looks like an outage:

| constant | value | why |
|---|---|---|
| `POLL_SECONDS` | 10 | how often the guard looks |
| `COOLDOWN_SECONDS` | 25 | floor between hops |
| `QUIET_SECONDS` | 12 | log quiet enough to mean no stream |
| `QUIET_MAX_WAIT` | 40 | cap on waiting for quiet |
| `REWALL_SECONDS` | 180 | how soon a wall counts as right after a hop |
| `ROTATION_RETRY_SECONDS` | 90 | hold after a hop that could not be confirmed |
| `FAILED_HOPS_MAX`, `BACKOFF_SECONDS` | 2, 2 min | pause after consecutive failed hops |
| `FREE_WALL_HOPS_MAX`, `FREE_WALL_BREATHER` | 2, 20 min | rest when the allowance follows neither address nor Tor |
| `FAST_WALLS_MAX`, `FAST_WALL_BREATHER` | 4, 2 min | Tor/custom exits that keep hitting a wall immediately |
| `ROTATION_HOLD_SECONDS` | 30 s | max request hold while a fresh rotation runs |
| `RETRY_BUDGET_SECONDS` | 12 s | post-repair retry window |

### Auto-Resume

Auto-Resume is a separate consent gate from rotation and is enabled by default;
the flag is `lane/auto_resume.flag`, with `"0"` (or any file whose trimmed
content is `0`) disabling it. When disabled, `_dispatch_auto_resume` only logs
and returns: it does not clear lockout rows, does not send `continue`, and does
not stamp or prune the pending queue, so turning it back on later can still
resume the verified chats.

When enabled, a post-rotation dispatch:

1. deletes only the five lockout keys in the OpenCode Desktop `drafts.sqlite`
   `state` table: `free-limit`, `go-upsell`, `free_usage_limit`, `usage_limit`,
   `quota_exceeded`;
2. verifies every queued session against `opencode.db` via
   `session_wall_status`: a session is `stuck` only when its newest
   `user`/`assistant`/`idle` row is an `assistant` row with `finish=error` or an
   `idle` row with `outcome=failed`, and that row's own `error` object contains
   a quota marker; a bare `429` is not enough. Legacy rows without an `error`
   key fall back to the whole row. Archived, missing, unknown, finished, active,
   or differently-errored chats are `not_stuck`/skipped;
3. waits 1.5 s, then spawns `opencode run --session <id> continue` per session
   with the session's directory as cwd when it still exists; skips a session
   whose `continue` is already running;
4. calls `on_sent(session_id)` only after a process spawn succeeds. The guard
   stamps `resumed` and clears pending only for those ids; a verified chat whose
   spawn failed remains queued for the next attempt.

At startup, when Auto-Resume is enabled and rotation is not paused, `rescue`
scans stuck sessions from the last 12 hours, skips sessions handled within the
last 15 minutes, queues the rest, and bumps `wall_generation`/`wall_pending`.
Nothing is sent on the old limited address; the normal post-rotation dispatch
sends after a fresh address lands.

## Client config lifecycle

The lane is a transport. When it is off, the client has to be exactly as it
was, or the machine is left pointing at a closed port and the only way back is
deleting a config file by hand.

Two files are touched, and both have a way back:

- `service.json` gets `HTTPS_PROXY`/`HTTP_PROXY` on 41987 and a loopback
  `NO_PROXY`. Removing them restores direct egress. Unrelated keys, including
  the service password, are preserved.
- `opencode.json` can have a provider `baseURL` pointing at 41988. It is read
  with `utf-8-sig` (a BOM makes the client reject the whole config) and written
  atomically as plain UTF-8. Before the first wire the original `opencode`
  provider entry is copied once to `lane/client_patch.json`; later wires never
  overwrite that snapshot with the relay address. `wire_client` removes `npm`
  from the provider entry (so the built-in model catalogue stays), sets
  `options.baseURL`, and defaults `options.apiKey` to `public`.
  `unwire_client` restores the snapshot or, with no snapshot, removes a
  loopback `baseURL`/`apiKey=public` only when it still points at loopback. It
  also clears any provider whose `baseURL` points at the lane's own
  `127.0.0.1` loopback ports 41987/41988, including `localhost` spellings. A
  config that was never wired is not rewritten at all.

`unwire_client` runs when the service proxy is switched off, when the dashboard
exits, and at dashboard startup when nothing is listening on the relay port.
The startup pass also clears an address written by an older build that kept no
snapshot: any provider `baseURL` on one of our own loopback ports is ours to
remove, and nothing else in the client listens there. `zen_relay.py --wire` and
`--unwire` print the result and exit `1` when the config could not be read or
is not valid JSON/not a JSON object; other outcomes exit `0`.

`zen_relay.py` serves the loopback model relay on `127.0.0.1:41988` separately
from the optional VPS `blockrelay.py`. It maps `/v1/...` to
`/inference/openai/v1/...`, exposes `/health`, and dials the inference host
through `zen_proxy`'s single upstream path (`open_upstream` -> the same
`_connect_upstream` rotation hold/repair). Request bodies are validated before
forwarding: malformed or negative `Content-Length`, truncated bodies, malformed
chunked framing, and bodies over 32 MiB return `400` JSON and are never
forwarded. Responses are streamed; `IncompleteRead`, short `Content-Length`
bodies, and upstream errors are logged, close the client connection, and never
send a completed chunked terminator. A 403/429 whose body prefix carries a wall
marker atomically writes `lane/relay_wall.json` for the guard; every response
updates the request/byte/rate-limit snapshot in `lane/relay_budget.json`.
Credentials in proxy strings are redacted before display, logging, and
diagnostics.

## Versioning and updates

Version identity and version transitions are separate concerns:
`versioning.py` owns SemVer 2.0.0 parsing/comparison, channels (`stable`,
`beta`), build identity (`VERSION`, `build_info.json`), installed identity
(`installed.json`), path/version parsing, and state-schema compatibility;
`updater.py` owns safe transition between releases. The version line starts at
`0.0.1` (`stable` as `0.x.y`, `beta` as `0.x.y-beta.N`).

`VERSION` and `build_info.json` in the repo root are the build identity, and
`versioning.current_build_info()` requires them at runtime. `build_info.json`
also records `build_kind` (`release` or `dev`; older metadata without the field
defaults to `release`). The installed copy lives beside the app
(`%LOCALAPPDATA%\opencode-unlimited\installed.json`) and records the installed
version, channel, commit, build time, state schema, and the hash of the
installed executable. The dashboard badge, window title, `--version`, and
`doctor` all read the same identity; `doctor` appends `, dev build` for dev
builds. A release is only compatible when its SemVer is newer than the
installed version (anti-downgrade), its channel matches the selected channel,
its `min_app` is satisfied, and its `state_schema` is readable by the installed
app (ranging from `MIN_SUPPORTED_STATE_SCHEMA` to `CURRENT_STATE_SCHEMA`).

`build_multi_exe.ps1` is the dev/baseline builder: it embeds a non-publishable
identity (`0.0.0-dev.<shortsha>`, suffixed `.dirty` when the tree is dirty),
`build_kind: dev`, and current source state schema in a temporary metadata
directory. It never reads or modifies the repository `VERSION` or root
`build_info.json` and produces no tags, manifests, signatures, or releases; its
output is the root `Switchback.exe`. `scripts/release.ps1` builds from `VERSION`
in release mode to `dist\release\Switchback.exe` and packages it. The updater
(`_validate_identity`) and `release_tool.py manifest` both require
`build_kind: release`; dev builds skip the automatic update scheduler while the
manual Update dialog remains available.

### Trust and manifest verification

Each channel publishes a manifest (`stable.json` or `beta.json`) with a
detached binary RSA PKCS#1 v1.5 SHA-256 signature (`<channel>.json.sig`).
`update_trust.UPDATE_PUBLIC_KEYS` embeds the RSA-4096 public keys
(`sb-2026a`, currently signing, and `sb-2026b` for rotation); private keys stay
offline under `%USERPROFILE%\.switchback-signing` and are never committed or
given to CI. Verification is pure Python standard library (`hashlib` + `pow()`
over a parsed DER SubjectPublicKeyInfo key); no third-party crypto dependency.
The detached signature is verified against the raw manifest bytes before JSON
parsing or any field is trusted, and strict JSON parsing rejects duplicate keys.

`check_for_update` fetches manifest and signature directly over HTTPS while
ignoring proxy environment variables and the local lane, with response size and
URL/redirect validation. It then enforces channel match, newer SemVer, `min_app`,
and state schema before reporting an update as available. Settings live in
`updates/settings.json` (channel preference). The dashboard scheduler runs a
forced check immediately on every launch (`force=True`, bypassing the
24-hour `AUTO_CHECK_INTERVAL` gate), then keeps the 24-hour cadence alive; it
runs only for release builds when `OUC_DISABLE_UPDATE_CHECK` is not set, skips
while an apply/health transition is active, and records
`startup_check={"state":"disabled"}` for dev builds. The launch result is recorded as
`startup_check` in the read-only update snapshot, and the dashboard opens a
startup dialog showing either **Switchback is up to date** with the current
version or **Update available** with **Update now** / **Later**. **Update now**
confirms once, downloads and verifies the bundle, then starts the install
helper and restarts; **Later** dismisses the prompt for the current launch.
Nothing is downloaded or installed automatically.

### Staging, apply, and rollback

`stage_update` downloads the bundle over the same direct-HTTPS path, checks
bundle byte size and SHA-256, validates every archive entry against the
manifest (path allowlist, zip-slip rejection, file count/size limits, per-file
SHA-256), and extracts into `updates/staging/<version>`. Update state moves
`idle -> downloading -> staged` (failure records `failed`); state lives in
`updates/state.json` under a cross-process lock with bounded history and is
written atomically. `Switchback` bundles are single-bundle releases: the exe,
`scripts/`, `VERSION`, `build_info.json`, and wrapper shims are replaced
together so a mixed-version install cannot happen.

`spawn_apply_helper` requires a staged update, the canonical
`%LOCALAPPDATA%\opencode-unlimited\Switchback.exe`, and `installed.json`,
transitions state to `applying`, and launches a detached helper
(`--apply-update` with a single-use token). The dashboard closes so files can
be swapped. The helper uses `updates/apply.lock`, pauses the keeper/guard/
watchdog workers (preserving `workers_off.flag` and disabled tasks so restore
does not resurrect user-stopped workers), snapshots and backs up the current
bundle into `updates/backup/`, swaps files transactionally, and runs the new
canonical exe with `--update-health --expected-version <v> --token <t>`. The
health stamp writes `updates/health.json` and exits 0/1. Success transitions to
`committed` and relaunches the dashboard; failure (or a failed swap) restores
the backup, resumes workers per the snapshot, and records `rolled_back`/
`failed` in `updates/state.json` and `lane/update.log`. A failed rollback is
reported as failed rather than hidden. `--version`, `--check-update`,
`--apply-update`, and `--update-health` are routed from the CLI before GUI
startup; `doctor` reports the installed version, deployed scripts version, exe
identity, compatibility, and the last update state.

Changing the channel in the dashboard persists `updates/settings.json` and
discards any update staged for another channel (`updates/staging`,
`updates/downloads`, available/staged state cleared). The top action bar
exposes a single **Check Update** button that opens the Update dialog; the
dialog shows current version, channel selector, status/notes, and Check /
Download / Install & restart actions using thread-based background jobs and an
explicit `UpdatePaths(dest_dir=..., lane_dir=...)` so tests never touch the
real per-user directory. The startup update dialog shares the same snapshot and
jobs: **Details** opens the full Update dialog, **Later** dismisses it, and
**Update now** downloads with `download_update`, waits for the verified staged
result, then invokes `install_update` without a second confirmation (a single
confirmation dialog precedes the flow). Install always requires explicit user
confirmation and closes the dashboard only after the helper starts.

`scripts/release_tool.py` is the offline release tool:
`bundle` (exe + worker scripts + VERSION + build_info.json into a deterministic
zip; default exe `dist/release/Switchback.exe`), `manifest` (inspect the zip,
verify its embedded identity, and write `<channel>.json`), `sign` (OpenSSL
PKCS#1 v1.5 SHA-256 detached signature; refuses keys inside the repo),
`checksums` (`SHA256SUMS` + optional raw signature), and `verify` (checks a
manifest against embedded or offline keys). The bundle worker list is derived
from `avatar_ui._WORKER_FILES` via AST and extended with `versioning.py`,
`update_trust.py`, and `updater.py`. `manifest` rejects dev bundles and any
`VERSION`/`build_info.json` that disagrees with the requested version, channel,
or state schema.

The interactive release wizard wraps a release build and those tools on the
maintainer's machine; it requires a clean tree, OpenSSL, the offline key,
`gh auth login`, and a public GitHub repository (release assets in a private
repository cannot be fetched by the unauthenticated in-app updater):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\release.ps1
```

The wizard validates `VERSION`/root metadata and source state schema, builds
the release executable into `dist\release\Switchback.exe` through the shared
`scripts/build_common.ps1` engine (leaving the root baseline `Switchback.exe`
untouched), checks `--version` and generated metadata, prompts for release
notes, runs `bundle -> manifest -> sign -> verify -> checksums`, prints every
artifact with its SHA-256, and asks a default-No confirmation before creating
the GitHub draft release `v<version>`. It never commits or pushes git history.
Assets upload one at a time with retries; only after every asset succeeds is
the draft published (`gh release edit --draft=false --latest`). If upload
fails, the draft is retained and `-PublishOnly` resumes from the verified
`dist\release` artifacts without rebuilding (the recorded build commit must
still match `HEAD`). On success it downloads
`/releases/latest/download/stable.json` and its `.sig`, checks the served bytes
match the local signed manifest, and re-verifies the signature. The wizard
currently publishes stable `X.Y.Z` only.

The underlying offline steps remain available directly:

```powershell
python scripts/release_tool.py bundle --version 0.0.2 --channel stable
python scripts/release_tool.py manifest `
  --bundle dist/release/Switchback-0.0.2-win64.zip `
  --version 0.0.2 --channel stable --notes-file notes.md `
  --out dist/release/stable.json
python scripts/release_tool.py sign --input dist/release/stable.json `
  --key-id sb-2026a --use-embedded-key
python scripts/release_tool.py verify --manifest dist/release/stable.json `
  --key-id sb-2026a
python scripts/release_tool.py checksums `
  --files dist/release/Switchback.exe dist/release/Switchback-0.0.2-win64.zip dist/release/stable.json `
  --key-id sb-2026a --use-embedded-key
```

Upload `Switchback.exe`, the bundle zip, `<channel>.json`, `<channel>.json.sig`,
`SHA256SUMS`, and `SHA256SUMS.sig` as GitHub release assets. Private keys stay
under `%USERPROFILE%\.switchback-signing`; `release_tool.py` refuses to read or
write them inside the repository.

## Windows install, firewall, and desktop copy

`install.ps1` checks for a real OpenCode CLI, deploys scripts and `.cmd` shims
with atomic writes, updates the User PATH, removes `lane/workers_off.flag`,
installs firewall rules when elevated (warn and continue otherwise), registers
the Keeper, Guard, and Watchdog logon tasks with Task Scheduler, and keeps the
HKCU `Run` fallback only for tasks whose registration was refused. It clears
stale `Run` values for tasks that did register, wires `service.json` to
`127.0.0.1:41987`, wires the model relay with `zen_relay.py --wire`, and runs
`doctor.py`. It also installs `Switchback.exe` to the canonical
`%LOCALAPPDATA%\opencode-unlimited\Switchback.exe` (accepting
`Switchback-Avatar.exe`, or a portable copy from `Downloads`, and copying
rather than deleting the source), creates Desktop and Start Menu
`Switchback.lnk` shortcuts, mirrors `VERSION`/`build_info.json` to the data
root, and clears any pending `updates/` state/staging/helper/backup so a
manual repair supersedes an interrupted automatic update. A frozen app's
Install / repair does the same integration in `avatar_ui.py`, gated on
`sys.frozen`. `uninstall.ps1` writes `workers_off.flag` first, removes tasks and
`Run` values with verification, unwires the model relay, strips the service
proxy env keys from the CLI and `service.json`, deletes both firewall rules with
verification, removes the PATH entry with verification, disconnects WARP, removes
both shortcuts and the `updates/` directory with verification, deletes the local
data root with verification, and exits `1` if any step fails. A frozen
dashboard uninstall preserves the currently running executable while removing
its siblings. OpenCode chats/projects and the WARP install are left untouched.

`ouc_firewall.py` (`install|remove|status`) manages two outbound rules:
`OUC_LEAKGUARD_CLI` for the real CLI `.exe` and `OUC_LEAKGUARD_DESKTOP` for the
Desktop `.exe`. Each blocks only public destination ranges (the IPv4 public
ranges plus `2000::/3`), leaving loopback and private/LAN destinations alone,
with `profile=any` and `enable=yes`. Installation requires Administrator,
clears old rules first, and rolls back if the second rule fails; `remove`
verifies the rules are gone and fails if one survives; `status` exits `0` only
when a rule exists.

`desktop_brand.py` rewrites only the desktop copy strings inside
`resources/app.asar` by appending changed entries and moving the header; the
original 230 MB archive is not duplicated. State lives under `desktop/`:
`state.json`, the original-header baseline `header.bin` (never taken from a
patched archive), `wanted.flag`, `restore.flag`, `brand.lock`, and `brand.log`.
`apply`/`restore` take the lock, write a temp file beside the archive, read back
every patched and untouched entry, then swap atomically. A build whose Electron
asar integrity fuse is on is refused. While OpenCode holds the archive open,
`apply`/`restore` record intent flags instead of writing; `sync` resolves a
`restore.flag` first, then applies a pending patch or repairs an archive replaced
by an app update. The keeper runs `sync` on startup, every 900 s, or immediately
when an intent or archive stamp change is detected.

## State

Everything lives under one root so an uninstall can find all of it.

| path | contents |
|---|---|
| `guard/state.json`, `guard/state.json.lock` | log offset, hop history, blacklist, latches, `pending`/`resumed`, `wall_generation`/`handled_wall_generation`, `wall_pending`/`wall_seen` |
| `guard/guard.log`, `guard/heartbeat.txt` | rotation history, liveness (heartbeat older than 240 s is stale) |
| `keeper/keeper.log`, `keeper/heartbeat.txt` | tunnel and listener history, liveness |
| `lane/egress_mode.json` | active mode and its options |
| `lane/proxy.log`, `lane/proxy_status.json` | proxy history, live tunnel count, recent events, last error, runtime edge failures |
| `lane/relay.log` | local model-relay request history, including wall/stream errors |
| `lane/relay_wall.json` | last wall the local relay saw (status + timestamp) |
| `lane/relay_budget.json` | relay request/byte counters and last rate-limit header snapshot |
| `lane/watchdog.log` | watchdog start/restart outcomes |
| `lane/auto_resume.flag` | Auto-Resume preference (`0` disables; absent/non-zero enables) |
| `lane/auto_repair.json`, `lane/auto_repair.log` | Auto-Repair preference and action log |
| `lane/strict_proxy.flag` | strict fail-closed mode |
| `lane/fallback.flag` | timestamp of the last fallback dial used by the guard to ignore walls that never used the rotated address |
| `lane/edge_pool.json`, `lane/edge_pool.json.lock` | validated edge health cache, probe metrics, runtime feedback, cross-process lock |
| `lane/edge_override.txt`, `lane/edge_reroll` | pinned edge preference and manual re-roll trigger |
| `lane/last_edge.txt` | edge the proxy last pinned |
| `lane/client_patch.json` | provider entry as it was before the first wire |
| `lane/workers_off.flag` | user stopped the lane on purpose; suppresses startup and watchdog recovery |
| `keeper.pause`, `keeper.pause.lock` | rotation lease (`until`, `reason`, `pid`, `token`) and its lock |
| `desktop/state.json`, `desktop/header.bin` | desktop copy patch state and original archive header baseline |
| `desktop/wanted.flag`, `desktop/restore.flag`, `desktop/brand.lock`, `desktop/brand.log` | deferred apply/restore intents, lock, history |
| `VERSION`, `build_info.json`, `installed.json` | build/installed release identity (version, channel, state schema, commit, exe hash) |
| `updates/state.json`, `updates/state.lock` | update status, available/staged release, progress, errors, bounded history |
| `updates/settings.json` | selected update channel (`stable`/`beta`) |
| `updates/staging/`, `updates/downloads/` | verified staged release files and download scratch |
| `updates/backup/`, `updates/helper/`, `updates/health.json`, `updates/apply.lock` | apply backup, helper lease/token, health-check stamp, single-apply lock |
| `lane/update.log` | update check, download, apply, rollback, and health history |
| `scripts/` | deployed copies of `src/*.py` the workers import |
| `bin/` | CLI shims on PATH |

Log files are rotated at 1 MiB under a sibling `<log>.lock`. Temporary files are
same-directory `.*.tmp` files removed on failure; nothing is left half-written
in place.

Deployment copies each module through a temp file and a replace, so a worker
never imports a half-written file. Nothing runs during the swap.

## Invariants

1. One dialler. Every outbound path, including the local model relay, goes
   through `_connect_upstream`. Tor and custom routes own the request and never
   fall through to WARP or a direct dial; strict mode fails closed.
2. A rotation never lands on a stream unless the wall already killed it.
3. Bind a local address only when the scope needs a hard pin; TUN uses unbound
   pinned edges, and non-OpenCode TUN hosts require a healthy WARP gate.
4. A client config that the lane changed is changed back.
5. State is per user, under one root, read fresh each poll. No in-memory truth
   that survives a restart. Shared state/config files are written atomically
   and guarded by cross-process locks where they are read-modify-written.
6. A failure is recorded where a human can read it: `proxy.log`, `guard.log`,
   `relay.log`, `relay_budget.json`, `proxy_status.json`, `watchdog.log`,
   `auto_repair.log`, `brand.log`.
7. Fallback dials are recorded (`fallback.flag`), because a wall measured over
   a fallback says nothing about the address the lane is rotating.
8. Seeds are bootstrap candidates, never trusted edges. Only a successful
   TCP+TLS `/cdn-cgi/trace` probe places an edge in the healthy pool.
9. Validation and negative runtime feedback are gated on a healthy WARP TUN
   route; an unhealthy tunnel or isolated/side route never poisons the cache.
10. Auto-Resume disabled means no mutation: no `drafts.sqlite` purge, no
    `continue`, no pending/resumed changes. `resumed` is stamped only for chats
    whose process was actually spawned, and a handled wall never invents a
    resume stamp.
11. Watchdog and startup recovery honor `workers_off.flag`; Watchdog and
    Auto-Repair skip disabled/missing tasks, and Auto-Repair never switches the
    user's selected egress mode.
12. A WARP running mode owned by the Cloudflare WARP client
    (`consumer_overrides`) is not force-written; the saved scope is aligned to
    it once.
13. Firewall rules target only the OpenCode CLI/Desktop executables, require
    Administrator, and are verified on removal.
14. An update manifest is trusted only after its detached RSA signature verifies
    against an embedded public key; private keys never enter the repo or CI.
    Updates are never downloaded/installed without user confirmation, never
    downgrade, and never mix versions: exe, scripts, VERSION, and build_info.json
    swap as one bundle, with automatic rollback when the new build fails its
    health check. Manual install/repair and channel switches discard stale
    staged updates.

## Failure modes

| symptom | cause | where it is handled |
|---|---|---|
| client cannot reach any model with the lane off | provider or service proxy left wired | `unwire_client`, startup restore |
| `WinError 10049` on every request | binding a replaced tunnel address | `_open_pinned_any(bind_local=False)` |
| `Endpoint is unavailable` in the client | dial failed during the reconnect gap | `_connect_with_retry`, `_connect_upstream` rotation hold/repair budget |
| requests fail immediately under strict mode | selected egress unavailable and fail-closed is intentional | `_open_warp_direct` / `zen_lane`, disable strict to allow fallback |
| nothing rotates at all | no worker process and no logon task | startup ensure, watchdog |
| worker alive but wedged | mutex held, heartbeat stale (over 240 s) | watchdog kills only the matching worker script/flag, starts task, verifies mutex + heartbeat |
| rotation never happens while browsing | a hot log keeps the quiet window open | quiet cap, urgent wall path |
| lane parks for hours | waiting for the UTC reset after a wall | bounded breather instead |
| no recovery after permissions change | mutex still held by a dead process | `is_mutex_held` checks and kill paths |
| recovery starts a worker the user stopped | `workers_off.flag` ignored or task disabled | watchdog checks `workers_off.flag` and skips missing/disabled tasks; `start_keeper` requires `keeper_running or task_enabled` |
| pinned edge black-holes every request | dead seed or expired edge kept forever | `edge_pool.py` probe, TTL cache, runtime cooldown, validated-over-seed |
| edge health suddenly all red while tunnel flaps | probing/counting failures without a live WARP route | `health_gate()` pauses validation and negative feedback |
| concurrent workers corrupt edge cache/state | read-modify-write without lock or half-written file | cross-process `file_lock` + atomic temp replace |
| stale pause blocks every request/rotation | crashed owner left `keeper.pause` | token/pid-checked cleanup under `keeper.pause.lock`, expiry cleanup |
| handled wall resumes the wrong chat | stale `resumed` assumption without verifying DB | `wall_generation` + `handled_wall_generation`, strict `session_wall_status`, `on_sent` callback |
| guard state unreadable after crash | truncated JSON | reset offset to end of log, atomic save |
| firewall rule left behind after uninstall | missing admin or failed netsh delete | execute with elevation; uninstall/remove verify and fail loudly |
| desktop patch breaks app start | Electron asar integrity fuse enabled | `desktop_brand` refuses and writes nothing |
| relay hangs or saves truncated body | unvalidated Content-Length/chunked framing | `zen_relay` returns 400, logs stream errors, closes connection |
| corrupt client config touched | invalid JSON or non-object config | `--wire/--unwire` exit 1 and leave file untouched |
| update manifest or bundle tampered | signature/hash/path validation failure | `updater` rejects before parse/stage; state records `failed` |
| new version fails to start after update | health check failure | apply helper restores backup, resumes workers, records `rolled_back` |
| mixed-version install or half-swapped files | partial file replacement | single-bundle transactional swap with backup and `updates/apply.lock` |
| update staged for the wrong channel | user switches channel | dashboard settings write clears staged download/state |
| shutdown warning `Failed to remove temporary directory: ..._MEI...` | onefile DLL search directory inherited by long-lived children via `ProcessParameters->DllPath` | `ouc_common.clear_pyinstaller_dll_directory()` at `avatar_ui.main()` start; `clean_child_env` strips `_PYI_*`/`_MEI` from child environments |

## Tests

`python -m unittest discover -s tests` runs the suite (627 unit tests on
Windows). The tests that matter for this document:

- `test_relay_route.py` covers the wire/unwire round trip, snapshot preservation,
  loopback cleanup, BOM-free atomic writes, malformed config exit codes,
  truncated/malformed body and chunk handling, stream errors, and relay wall
  pickup
- `test_reliability.py` covers edge failover, the bind-free TUN path, strict
  routing, the free-wall latch, auto-repair action limits/cooldowns, state-file
  locking, auto-resume queue behavior, and onefile child-environment/DLL-path
  isolation
- `test_edge_pool.py` covers seed labelling, discovery/validation, the WARP
  health gate, TTL cache, runtime feedback merge and stale-validation guards,
  validated-over-seed selection, proxy/UI integration, and doctor output
- `test_auto_resume.py` covers strict stuck classification (including bare 429),
  startup prefilter, spawn-only `resumed` stamps, in-flight skip, and
  resume-target selection
- `test_desktop_brand.py` covers apply/restore/sync, deferred intents while the
  app is open, fuse refusal, baseline safety, and locking
- `test_watchdog.py` covers stale/missing heartbeats, verified restarts,
  disabled tasks, `workers_off.flag`, and restricted kill matching
- `test_hardening.py` covers endpoint normalization, WARP route health, strict
  fail-closed mode, firewall rules, credential redaction, launch token guard,
  cached probes, and serialized/rotating logs
- `test_egress_modes.py` covers mode ownership, WARP client mode handling, and
  the keeper's drift handling
- `test_guard_pause.py` covers what blocks a rotation and what does not,
  wall-generation handling, corrupt-state recovery, and disabled Auto-Resume
  being mutation-free
- `test_route_ownership.py`, `test_account_pool.py`, `test_keeper_handover.py`,
  and `test_tor_lane.py` cover route isolation, account switching, WARP-to-Tor
  handover, and Tor exit selection
- `test_versioning.py` covers SemVer ordering/parsing, channel rules,
  build/installed identity, compatibility gates, and version CLI output
- `test_updater.py` covers HTTPS URL validation, stdlib RSA verification, strict
  manifest/schema validation, update checks, staging limits, and public state
- `test_updater_apply.py` covers transactional apply/rollback, health stamps,
  anti-downgrade, worker pause/restore preserving `workers_off.flag`, apply
  locking, and helper CLI behavior
- `test_release_tool.py` covers bundle layout/determinism, manifest generation,
  offline OpenSSL signing boundaries, checksums, and verification
- `test_stage3_integration.py` covers dashboard update API/jobs, channel
  invalidation, scheduler kill switch, forced launch check and startup summary,
  CLI routing, frozen install/uninstall helpers, installer/uninstaller scripts,
  dashboard update controls, and the startup Update now/Later prompt

## Where to change what

| change | file |
|---|---|
| a new egress mode | `proxy_chain.py`, then `_open_upstream` |
| how a connection is dialled | `zen_proxy.py` |
| edge discovery, validation, health cache | `edge_pool.py` |
| when a wall triggers work | `zen_guard.py` |
| auto-resume targeting/lockout purge | `auto_resume.py` |
| what the client is told at the transport | `zen_relay.py` |
| WARP endpoint validation/auto-heal | `clean_endpoint.py` |
| watchdog recovery/recovery verification | `ouc_watchdog.py` |
| firewall kill-switch rules | `ouc_firewall.py` |
| desktop copy patch | `desktop_brand.py` |
| install, tasks, service wiring, auto-repair | `avatar_ui.py`, `install.ps1`, `uninstall.ps1` |
| version identity/channels/compatibility | `versioning.py`, `VERSION`, `build_info.json` |
| embedded update signing keys | `update_trust.py` |
| update check/stage/apply/rollback/health | `updater.py` |
| offline release bundling/signing/checksums | `scripts/release_tool.py` |
| dashboard markup | `src/ui/index.html` |
| onefile DLL-directory isolation / child environments | `ouc_common.py` |
| health checks/exit status | `doctor.py` |
