# Switchback

[![Version](https://img.shields.io/badge/version-0.0.1-6b8cff?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078d4?style=flat-square)](#linux)

Switchback rotates the egress address that OpenCode's free tier is metered on,
and picks the running chat back up after the swap. Five routes: Cloudflare WARP,
a clean WireGuard endpoint, Tor, your own proxy pool, and a relay you host.

![Switchback dashboard](assets/ui-preview.png)

Keep the credit and the MIT license if you fork this. Don't strip the author
and ship it as your own work.

The folder under `%LOCALAPPDATA%` is still called `opencode-unlimited`, and so
are the scheduled tasks. That is the upgrade path, not a leftover: existing
installs replace their files in place instead of ending up with two copies
fighting over the same ports.

## What it does

OpenCode's free allowance is counted against the public address your requests
arrive from, not against a session or an account. A `/64` on IPv6, a `/32` on
IPv4, per UTC day, counted in requests.

So Switchback changes the address. When the client logs a free-limit error the
guard rotates the route, deletes the lockout rows OpenCode Desktop writes into
`drafts.sqlite` (only the five keys `free-limit`, `go-upsell`,
`free_usage_limit`, `usage_limit`, `quota_exceeded` in its `state` table), and
sends `continue` only to chats verified as still stuck in `opencode.db`. A chat
counts as stuck only when its newest `user`/`assistant`/`idle` row is an
`assistant` row with `finish=error` or an `idle` row with `outcome=failed`, and
that row's own `error` object carries a real quota marker; a bare `429` is not a
wall. Finished, active, archived, missing, or differently-errored chats are
skipped, as is a `continue` that is already running. It never types into the
focused window or guesses the latest session. History stays where it is; only
those lockout rows are touched, and only while Auto-Resume is enabled. Disabled
means disabled: the guard does not purge lockouts, send `continue`, or mutate
its resume queue.

That is the whole trick, and it is worth knowing where it stops working: if two
confirmed new WARP addresses both come back walled, the allowance is not
following the address any more. On WARP the guard then moves the lane to Tor
instead of reconnecting the tunnel forever. On Tor and custom pools it just
swaps the exit and moves on; four fast walls in a row take a 2-minute breather.
A handled wall is closed without inventing a resume stamp for chats that were
not actually sent a `continue`.

## Quick start (Windows)

No Python needed, the app is a single executable.

1. Download `Switchback.exe` from the repository root and run it. A SmartScreen
   prompt is expected on an unsigned build; see [the note below](#smartscreen).
2. The left panel carries the worker switches. Keeper, Guard, Desktop App
   Proxy and Auto-Resume are on by default, and Auto-Repair watches in the
   background. Leave the protections on. Run the installer as Administrator if
   you also want the Windows Firewall kill-switch.
3. Use OpenCode the way you always do. When the wall shows up, the guard
   rotates and resumes.

Nothing else to configure. `install.ps1` (or **Install / repair system** in the
dashboard Maintenance menu) deploys the workers, registers the logon tasks with
the Watchdog, wires the OpenCode service proxy and model relay, installs the
firewall rules when elevated, clears `lane/workers_off.flag`, and runs `doctor`.
`uninstall.ps1` reverses all of it and verifies that the tasks, Run-key entries,
firewall rules, PATH entry, and data folder are gone. The installer also
installs or migrates `Switchback.exe` to the canonical
`%LOCALAPPDATA%\opencode-unlimited\Switchback.exe` (including a portable copy
from `Downloads`) and creates Desktop and Start Menu shortcuts.

## Updates and channels

Switchback starts its SemVer line at `0.0.1`, with two release channels:
`stable` (`0.x.y`) and `beta` (`0.x.y-beta.N`). The top action bar hosts a
single **Check Update** button; it opens the Update dialog where you can pick
the channel, see status and release notes, and check, download, or install.
Every launch immediately forces a signed update check and shows a small
startup dialog with the result: either **Switchback is up to date** with the
current version, or **Update available** with **Update now** / **Later**. The
check also repeats in the background every 24 hours. Nothing is downloaded or
installed until you confirm (**Update now** asks once before downloading;
**Later** dismisses the prompt for this launch). Development/baseline builds
carry a `0.0.0-dev.<commit>` identity and skip the automatic check; the manual
**Check Update** dialog still works. Only bundles with `build_kind: release`
are accepted by the updater.

- **Signed manifests.** Each channel publishes `<channel>.json` plus a detached
  RSA PKCS#1 v1.5 SHA-256 `.sig` from an offline RSA-4096 key. The app embeds
  only the public keys (`sb-2026a`, with `sb-2026b` ready for rotation); private
  keys stay offline and are never in the repo, CI, or release assets. The
  signature is verified with Python's standard library before the manifest is
  parsed or trusted.
- **Verified bundles.** After the manifest passes signature, channel,
  anti-downgrade, `min_app`, and `state_schema` checks, the release bundle is
  downloaded directly over HTTPS (bypassing the local lane and proxy
  environment), checked for size and SHA-256, and every file is verified
  against the manifest with zip-slip and extracted-size limits. It is then
  staged under `updates/`; the running install is unchanged until **Install &
  restart**.
- **Transactional apply and rollback.** A helper process waits for the dashboard
  to exit, pauses the workers, backs up the current bundle, swaps `Switchback.exe`,
  `scripts/`, shims, `VERSION`, and `build_info.json` together, and runs the new
  executable's health check. If the health check fails the whole previous
  bundle is restored, workers are resumed, and the failure is logged in
  `lane/update.log`. A manual Install / repair supersedes any pending update
  state, and switching channels discards an update staged for the old channel.
- **CLI.** `Switchback.exe --version` prints the build identity.
  `--check-update` runs a signed check and prints the result (add `--json` for
  machine-readable output). `--apply-update` and `--update-health` are internal
  entry points used by the apply helper and health check.
- **Manual downloads.** Release assets include `SHA256SUMS` and its `.sig` so a
  manual download can be verified against the same offline signing key. The
  first manual download still relies on HTTPS from GitHub and faces SmartScreen
  on an unsigned build; manifest signatures protect updates once the public key
  is embedded in an installed build. There is no Authenticode certificate.

## Routes

| Route | What it changes | Needs |
| --- | --- | --- |
| WARP | new `/64` from a re-registered WARP tunnel | Cloudflare WARP installed |
| Clean endpoint | which Anycast edge the tunnel dials | WARP, plus a ping test |
| Tor | new circuit, new IPv4 exit | Tor Expert Bundle (in-app download) |
| Custom pool | next node in your list, exit verified | a local SOCKS5/HTTP proxy |
| Relay | a block you own on a VPS | see [relay/](relay/README.md) |

Pick a tab, pick the route. The guard handles rotation on all five.

**WARP.** Full TUN on Windows keeps the adapter alive, which is what the `/64`
rotation needs. On Linux and on a VPS use the isolated proxy on
`127.0.0.1:40000` instead, so SSH and the host's own routing are left alone.
Use the WireGuard protocol, not MASQUE: MASQUE rides UDP 443, and some ISPs
throttle that into uselessness. In TUN scope, OpenCode hosts use the pinned edge
pool without binding a local address; other hosts use the TUN route only while
the WARP health gate is healthy. A WARP running mode owned by the Cloudflare
WARP client (`consumer_overrides`) is respected rather than overwritten on every
keeper tick.

**Clean endpoint.** For networks where Cloudflare's default Anycast addresses
are blocked or throttled. Ping test, pick the lowest number, apply. Endpoints
must be a bare `host:port` (IPv4, hostname, or bracketed IPv6); schemes, paths,
credentials, whitespace, and shell metacharacters are rejected before anything
reaches `warp-cli`. Auto-heal checks the WARP route is healthy and only accepts
an endpoint after verifying a real egress, trying the fastest few candidates.
If WARP reports `CF_HAPPY_EYEBALLS_MITM_FAILURE`, this is the fix, along with
resetting the tunnel keys.

**Edge health.** Pinned edges are not taken from a DNS answer or a built-in
seed on faith. Discovery collects IPv6 candidates through DoH and system DNS,
then each candidate must pass a TCP connect, a TLS handshake with the
`opencode.ai` SNI, and a `/cdn-cgi/trace` reply before it enters the healthy
pool. Seed addresses only bootstrap the first check and are labelled as seeds
until they pass; a stale validated edge is preferred over a seed. Results are
cached for 5 minutes in `lane/edge_pool.json`, protected by a cross-process
lock (`edge_pool.json.lock`) and written atomically. The Proxy tab shows how
many edges are healthy and how old the check is. Validation and negative
runtime feedback are paused while WARP is unhealthy, and skipped entirely for
isolated WARP, Tor, and custom egress because those paths do not pin Cloudflare
edges. Runtime dial failures cool an edge down for 2 minutes without poisoning
the validation cache; Re-roll and a prefix change pick from the healthy pool
and trigger a background refresh.

**Tor.** Start the daemon from the tab, or let it attach to Tor Browser on
`9150`. Rotation is `SIGNAL NEWNYM` and a wait for a different exit address.
Shared exits are often already spent, which is why a fast wall on Tor is
answered with another circuit rather than a pause; the exit is recorded as
burnt so the next circuit avoids it. A wall on Tor or custom is never counted
against WARP's failed-hop latch.

**Custom pool.** Paste addresses one per line (`127.0.0.1:7890`), or separated
by commas. SOCKS5 or HTTP. The node counts as rotated only after the exit
address has been checked from outside. A new custom route is not saved unless
the first listener is actually accepting connections, and switching to WARP,
Tor, or Clean keeps the saved custom pool intact. Inline proxy credentials are
redacted from the UI, logs, and diagnostics.

**Relay.** A CONNECT tunnel you run yourself, which hands each client a sticky
egress block and rotates it when it burns. It exists because WARP's `/64` pool
is shared and largely spent, and Tor exits are shared too. Setup, capacity math
and the token flow live in [relay/README.md](relay/README.md).

## What the switches do

- **Keeper** keeps the WARP tunnel connected and repairs it when it drops. It
  also keeps the loopback service proxy on `41987` and the model relay on
  `41988` served, and keeps the optional desktop copy patch in sync after an
  app update.
- **Guard** reads OpenCode's log and the relay's wall file, decides when a
  rotation is real, and drives the route change. Its state is locked and written
  atomically, so a crash or a second process cannot leave half a state file.
- **Desktop App Proxy** points the OpenCode desktop app at this proxy and clears
  the lockout rows after a successful rotation.
- **Auto-Resume** sends `continue` only to chats verified as still waiting on
  the limit error; finished or active chats are skipped. On by default; turn it
  off if you would rather press it yourself. The flag lives in
  `lane/auto_resume.flag` (absent or non-`0` means enabled, `0` means disabled).
  A spawn failure leaves that chat queued for the next attempt instead of
  stamping it resumed.
- **Firewall kill-switch** (Windows, needs Administrator) adds outbound block
  rules `OUC_LEAKGUARD_CLI` and `OUC_LEAKGUARD_DESKTOP` for the OpenCode
  binaries. Only public ranges are blocked; loopback and LAN stay reachable.
- **Strict fail-closed** refuses a request instead of falling back to a direct
  connection or another route when the selected egress is unavailable. Tor and
  custom routes never borrow the WARP address even without strict mode. Leave
  strict mode off unless a leaked request is worse than a failed one.
- **Auto-Repair** is on and only does safe things: start a stopped proxy,
  restart a wedged keeper, reconnect WARP, change edge, or rebuild the tunnel
  after repeated failures. It never switches your selected egress mode, clears
  chats, restarts OpenCode, or deletes a healthy WARP registration. Actions are
  rate-limited to 6 per hour with per-action cooldowns, respect the action lock
  used by manual setup/rotation, and skip a worker whose logon task is disabled
  or missing (`start_keeper` runs only while the keeper is alive or its task is
  enabled).
- **Auto-start at Windows sign-in** registers the Keeper, Guard, and Watchdog
  tasks. When task registration is refused, only the tasks that failed fall back
  to HKCU `Run` values; turning it off clears both storage paths and reports if
  anything could not be removed.

Streaming responses are protected on WARP and Clean only. Reconnecting WARP
tears the adapter down and resets every live socket, so the guard waits for the
session to go quiet before it reconnects, and the proxy holds a request for up
to 30 seconds while a fresh `keeper.pause` rotation is in progress. A Tor
circuit swap or a new proxy node does not touch open sockets, so those rotate
immediately on a 25 second cooldown. A WARP hop that lands on the same `/64`
never sends `continue`; a rotation with no confirmed new IPv6 pauses retries
for 90 seconds, and two failed or same-`/64` hops in a row take a 2-minute
breather.

## The allowance window

When the wall comes back twice on confirmed new addresses, the pause the guard
takes *is* the window: nothing to press, when it ends the guard clears the
lockout and continues the chats that were waiting. `Try now` forces one more
address if you want to test it.

A reboot or a fresh start is handled too. On launch, when Auto-Resume is on and
rotation is not paused, the guard looks for chats whose newest turn is still the
limit error within the last 12 hours and queues them for the next fresh address
(already handled chats retry after 15 minutes). A chat that already continued or
finished is not queued, and nothing is sent while the old limited address is
still active. Rotations and startup rescues bump a wall generation counter;
only a confirmed new address marks that generation handled, so an already
answered wall is closed without inventing a `resumed` stamp.

This is address rotation. It gets a fresh bucket when the provider hands one
out; it does not invent capacity that is not there. If every address you can
reach shares a spent bucket, the wall is real, and the answer is another route,
another provider, or the paid tier.

## Patching the desktop wording (optional)

OpenCode Desktop ships its strings inside `resources/app.asar`, including the
subscribe card that replaces the chat box. `src/desktop_brand.py` rewrites that
copy and nothing else, in place, by appending changed files and moving the
header. No second copy of the 230 MB archive is stored; only the original header
is kept as the restore baseline, and a patched archive is never saved as that
baseline.

```
python src/desktop_brand.py status     what is installed, what would change
python src/desktop_brand.py apply      rewrite the copy
python src/desktop_brand.py restore    put the archive back, byte for byte
python src/desktop_brand.py sync       apply a waiting request if safe
```

Close OpenCode first; it holds the archive open. The module refuses to patch a
build whose Electron integrity fuse is enabled, because a rewritten archive
would stop the app from starting. State lives under `desktop/` (`state.json`,
`header.bin`, `wanted.flag`, `restore.flag`, `brand.lock`, `brand.log`) and is
written under a lock with read-back verification before the archive is swapped.
If the app is open, `apply` or `restore` records an intent flag instead of
writing; the keeper runs `sync` on startup, every 15 minutes, or immediately
when an intent or a changed archive is detected, so an app update is patched
again and a restore requested while open completes after the app closes.

## Troubleshooting

**Free-limit banner stays in an open chat.** The client is still holding the
lockout row. `Deep reset identity` in the dashboard, or `Ctrl+R` in OpenCode.
If Auto-Resume is off, no lockout purge or `continue` is sent until you turn it
back on.

**`ECONNRESET` in the middle of an answer.** A connection was cut after bytes
arrived. Providers recycle long-lived streams, and so do ISPs. Look at the Proxy
tab: lines on different edges mean upstream is dropping you, repeated lines on
one edge are what Re-roll clears. The proxy keeps TCP alive on both sockets and
drains the client when upstream sends FIN, so Windows closes with FIN instead of
turning a finished response into a reset. A reset that happens after your client
already stopped reading is not counted against the route.

**`503` from the proxy.** The selected edge or the tunnel is not answering.
`Fix WARP (reset keys)` if the tunnel is down, `Re-roll` if only the edge is.
If the Proxy tab reports that validation is paused, repair the WARP tunnel
first; the edge cache is left alone until WARP is healthy again.

**WARP stuck on `Connecting...`.** Usually dropped UDP or stale keys. Reset the
keys, then pin an endpoint from the Clean Endpoint tab (port 2408 or 500).

**`Network: unstable`.** High latency, not a dead link. Traffic is still
flowing; leave the registration alone.

**Port 41987 or 41988 already in use.** Usually a socket left behind by a forced
shutdown. `Fix port conflict` restarts OpenCode's service through its own CLI
and re-wires the proxy.

**Shutdown warning `Failed to remove temporary directory: ...\_MEI...`.** Earlier
builds left the `_MEI` folder as the inherited DLL search directory for
long-lived children (OpenCode Desktop/CLI, `rust-anything.exe`, WebView2). Any
child that mapped `VCRUNTIME140.dll` from `_MEI` kept the folder locked after
Switchback exited. Starting with 0.0.1, Switchback clears the inherited DLL
directory before spawning anything and keeps `_MEIPASS` only as a process-local
DLL directory, so new launches clean up normally. Old `_MEI*` leftovers can be
removed once Switchback and its OpenCode child processes are closed.

**Requests fail fast while WARP is down.** Check whether Strict fail-closed is
on. In that mode the proxy returns a refusal instead of direct or Tor fallback;
turn strict mode off if a failed request is worse than a fallback. If the
firewall kill-switch is on, OpenCode's only allowed path is loopback, so the
local proxy must be running (`Keeper` + `Fix everything`).

**A worker is dead or has no heartbeat.** The Watchdog task checks every minute:
a fresh heartbeat is under 240 seconds, a dead worker is started through its
task, and a wedged worker still holding its mutex is killed and restarted only
after the new process proves its mutex and heartbeat. It does nothing while
`lane/workers_off.flag` exists or when the worker's task is disabled. See
`lane/watchdog.log`.

**Doctor exits with code 1.** At least one check is marked `[X]`; fix those
items first. `doctor` checks the keeper/guard, active route, WARP or Tor/custom
reachability, edge cache, external egress, firewall rule, real OpenCode CLI,
relay/proxy listeners, relay wiring, and PATH shim.

**Linux: `WARP proxy port 40000 is not listening`.** `systemctl --user restart`
the guard, or `sudo systemctl restart opencode-unlimited-keeper`.

### SmartScreen

PyInstaller executables get flagged by reputation checks, unsigned ones more
than most. The build disables UPX and embeds a version resource to stay out of
the way of heuristics, which is all it can do. Verify the file against the
repository, build it yourself, or sign it: `OUC_SIGN_PFX` plus
`OUC_SIGN_PASSWORD`, or `OUC_SIGN_THUMBPRINT`, with `signtool.exe` on `PATH`.
The embedded public key protects automatic updates; the first download is
trusted through HTTPS GitHub until an Authenticode certificate is available.

## How traffic flows

```
OpenCode Desktop / CLI
        |
        +-- HTTP(S) via service.json --> 127.0.0.1:41987 proxy
        |                                      (keepalive, edge failover, stream accounting)
        |
        +-- model baseURL in opencode.json --> 127.0.0.1:41988 model relay
                                               (same single upstream dialler)
        |
        v  both paths converge on one dialler
        +-- WARP full TUN      system adapter      fresh /64 (pinned edge, no bind)
        +-- WARP isolated      127.0.0.1:40000     fresh /64
        +-- clean endpoint     wg ip:2408          fresh /64
        +-- Tor                127.0.0.1:9050      fresh IPv4 exit
        +-- custom pool        node 1, 2, 3...     verified upstream
        +-- relay              TLS CONNECT         block owned by you
                                |
                                +-- prefix    source-bound IPv6
                                +-- warpgate  isolated WARP registration
                                +-- hybrid    prefix first, then warpgate
```

The local model relay on `41988` (ported by `src/zen_relay.py`) is separate from
the `blockrelay` server you host on a VPS. It validates request bodies and
chunked encoding, maps `/v1/...` to `/inference/openai/v1/...`, streams upstream
responses without buffering them, and records walls and rate-limit headers in
`lane/relay_wall.json` and `lane/relay_budget.json`. A truncated or incomplete
stream closes the client connection and is logged instead of being passed off as
a finished response. Tor and custom routes own the request and never fall
through to WARP or a direct dial; strict mode turns any unavailable route into a
fail-closed refusal.

The relay is reached through the Custom Proxy tab with a `relay://` string, so
there is no sixth control to learn.

## Linux

```bash
bash install.sh
```

Debian, Ubuntu, Fedora, Arch, openSUSE, NixOS. State and workers go to
`${XDG_DATA_HOME:-$HOME/.local/share}/opencode-unlimited`, the `opencode` shim to
`${XDG_BIN_HOME:-$HOME/.local/bin}`.

The lane starts the same Python proxy on an ephemeral loopback port and hands it
to the launched process only. Pointing `HTTPS_PROXY` at WARP's SOCKS listener
does not work; Bun ignores `socks5://` proxy variables, which is why the HTTP
CONNECT proxy exists on both platforms.

Two units: `opencode-unlimited-keeper.service` (root) and
`opencode-unlimited-guard.service` (user, with lingering when the installer can
enable it). Sudoers gets the exact commands the workers use and nothing else, so
a guard tick never hangs waiting for a password it cannot get. `OUC_WARP_MODE`
selects proxy or TUN; the installer picks proxy because a VPS that loses its
default route loses your SSH session with it.

`opencode-unlimited-doctor` checks the proxy modules, WARP's port, the shim,
both units, the kill-switch when TUN is on, stale pause files, and the edge
health cache (healthy count, age, failed/seed edges, and the current edge). It
exits non-zero when any check is marked `[X]`.

## Build and test

```bash
git clone https://github.com/imamrasyid/opencode-unlimited.git
cd opencode-unlimited
pip install -r requirements.txt
```

Windows development baseline (personal/latest-code build):

```powershell
powershell -ExecutionPolicy Bypass -File .\build_multi_exe.ps1
```

This builds the root `Switchback.exe` from the current working tree with a
non-publishable dev identity (`0.0.0-dev.<commit>`, plus `.dirty` when the tree
has uncommitted changes). It never reads or modifies `VERSION` or the root
`build_info.json`, and it does not tag, sign, bundle, or publish anything. Pass
`-SkipTests` to skip the pre-build test run. `build_exe.ps1` remains the legacy
`Switchback-Avatar.exe` builder and uses the same shared engine
(`scripts/build_common.ps1`).

Release wizard (maintainers):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\release.ps1
```

The wizard preflights `VERSION`, channel, a clean git tree, an unused tag,
OpenSSL, the offline signing key, `gh auth status`, and that the GitHub
repository is public (the updater fetches release assets without
authentication). It builds the release
from `VERSION` into `dist\release\Switchback.exe` without overwriting the root
baseline, runs tests (unless `-SkipTests`), verifies `--version` and generated
build metadata, prompts for release notes, and runs `release_tool.py` through
`bundle -> manifest -> sign -> verify -> checksums`. It prints every artifact
with its SHA-256 and asks a default-No question before creating the GitHub
draft release `v<version>`. Each asset is uploaded individually with retries,
then the draft is published; the wizard never commits or pushes git history.
If a network error interrupts an upload, the draft is kept and re-running with
`-PublishOnly` resumes the upload and publication without rebuilding. After
publishing it downloads `/releases/latest/download/stable.json` and its
`.sig`, confirms the served manifest matches the local signed bytes, and
re-verifies the signature. The wizard currently publishes `stable` (`X.Y.Z`)
releases only; beta feed publishing is not wired yet.

Tests (Windows; they drive scheduled tasks, the registry and the WARP client):

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

The suite covers routing and strict fail-closed mode, auto-resume targeting and
disabled behavior, edge-pool locking and health gating, desktop branding
apply/restore/sync, watchdog recovery verification, firewall rules, relay
wiring/validation, version identity/channels, signed manifests, update staging,
transactional apply/rollback and health checks, dashboard update actions,
onefile child-process isolation, and the reliability/rotation invariants.

Release bundles, manifests, checksums, and signatures are produced offline with
`scripts/release_tool.py` (`bundle`, `manifest`, `sign`, `checksums`, `verify`);
the release wizard wraps these steps. `bundle` defaults its executable to
`dist/release/Switchback.exe`, and `manifest` rejects dev builds or bundles
whose `VERSION`/`build_info.json` disagree with the requested release. Signing
keys live in `%USERPROFILE%\.switchback-signing` (or another location outside
the repository); the tool refuses private keys inside the repo and shells out
to OpenSSL for signing, while verification uses the app's stdlib code. The
release manifest and bundle steps are described in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#versioning-and-updates).

The build publishes through a retrying file swap, so an executable that is
currently running produces a readable error instead of `WinError 5`.

The module layout, the request path, the rotation pipeline and the state files
are described in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Credit

Upstream project built by [Avatar (Shadowy_Sphinx)](https://gitlab.com/Shadowy_Sphinx),
originally at [Shadowy_Sphinx/opencode-unlimited](https://gitlab.com/Shadowy_Sphinx/opencode-unlimited).
This maintained fork: [imamrasyid/opencode-unlimited](https://github.com/imamrasyid/opencode-unlimited).

MIT, copyright 2026 Avatar (Shadowy_Sphinx).
