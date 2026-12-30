# Changelog

Newest first. Version numbers match the badge in the README.

## Unreleased

### 0.0.1 - versioning and updater engine

Switchback now has a SemVer release identity and a signed, rollback-safe
updater for Windows.

- **Versioning engine.** `VERSION` and `build_info.json` feed
  `versioning.py` (SemVer 2.0.0, `stable`/`beta` channels, compatibility and
  state-schema rules, `installed.json`, exe hash). The dashboard badge/window
  title, `--version`, and `doctor` report the same version and channel;
  compatibility checks block downgrades and unreadable state schemas.
- **Signed update manifests.** Each channel publishes a manifest plus a
  detached RSA PKCS#1 v1.5 SHA-256 signature from offline RSA-4096 keys.
  Embedded public keys (`sb-2026a`, plus `sb-2026b` for rotation) verify
  manifests with stdlib-only code; strict JSON parsing and redirect/size caps
  guard the fetch. `scripts/release_tool.py` builds bundles, manifests,
  checksums, and signatures offline without committing private keys.
- **Verified staging.** Bundle size/SHA-256 and every extracted file are checked
  against the manifest, with path allowlists, zip-slip rejection, and extraction
  limits. Updates are fetched directly over HTTPS (ignoring the lane and proxy
  environment) and staged under `updates/`; nothing changes until the user
  confirms.
- **Transactional apply/rollback.** A detached helper waits for the dashboard
  to exit, pauses workers (preserving `workers_off.flag`), backs up and swaps
  the exe, scripts, shims, `VERSION`, and `build_info.json` as one bundle, then
  runs the new build's health check. Failure restores the previous bundle and
  resumes workers; state and history live in `updates/state.json` and
  `lane/update.log`.
- **Dashboard and CLI.** The top action bar exposes a single **Check Update**
  button that opens an Update dialog with current version, channel selector,
  status/notes, and Check / Download / Install & restart actions. Every launch
  forces an immediate background check (ignoring the 24-hour cache) and opens a
  startup update dialog that reports current version up to date or the
  available version, with **Update now** and **Later** actions; **Update now**
  downloads, verifies, and installs after one confirmation, and the 24-hour
  background check continues afterward. Switching channels discards a staged
  update from the other channel. CLI entry points: `--version`,
  `--check-update`, internal `--apply-update`, and `--update-health`.
- **Installer and build.** Windows install/repair installs or migrates
  `Switchback.exe` to `%LOCALAPPDATA%\opencode-unlimited\Switchback.exe`,
  creates Desktop/Start Menu shortcuts, mirrors identity files, and clears
  stale staged updates. Uninstall removes shortcuts and update state while
  preserving a running frozen executable. PyInstaller builds bundle
  `versioning`, `update_trust`, and `updater`.
- **Dev baseline vs. release packaging.** `build_multi_exe.ps1` (and legacy
  `build_exe.ps1`) are dev/baseline builders sharing the PyInstaller recipe in
  `scripts/build_common.ps1`; they embed `build_kind: dev` and a
  `0.0.0-dev.<commit>[.dirty]` identity without reading or modifying `VERSION`
  or root `build_info.json`. Dev builds skip automatic update checks (manual
  checks still work), while the updater and release manifest tool reject
  non-release bundles. `scripts/release.ps1` is the interactive release wizard:
  preflight clean tree/tag/OpenSSL/key/`gh auth`, release build to
  `dist\release\Switchback.exe` (root baseline untouched), `--version` and
  metadata verification, notes prompt, bundle/manifest/sign/verify/checksums,
  artifact/SHA-256 table, default-No GitHub publish confirmation, draft
  creation with per-asset upload retries, draft publication, published manifest
  byte/signature verification, and `-PublishOnly` resume without rebuilding;
  it never commits or pushes. Preflight requires a public GitHub repository
  because the in-app updater fetches release assets unauthenticated. Release
  metadata keeps `built_at` as ISO-8601 UTC instead of a locale-formatted
  timestamp. `_attach_parent_console` now preserves redirected stdout/stderr so the
  wizard can capture `Switchback.exe --version`.
- **Fixed `_MEI` shutdown cleanup warning.** `clear_pyinstaller_dll_directory()`
  clears the onefile bootloader's inherited DLL search directory at the start
  of `avatar_ui.main()` and re-registers `_MEIPASS` as a process-local DLL
  directory. WebView2, OpenCode Desktop/CLI, `rust-anything.exe`, workers, and
  shims now spawn with an empty inherited `DllPath` instead of resolving
  `VCRUNTIME140.dll` from `_MEI`, so the folder is no longer locked when the
  dashboard exits.

### Windows hardening pass (`eae3e56`)

Routing, auto-resume, recovery workers, and the installers.

### Fixed

- **Auto-Resume could resume the wrong chat.** A chat now counts as stuck only
  when its newest `user`/`assistant`/`idle` row is an `assistant` row with
  `finish=error` or an `idle` row with `outcome=failed`, and that row's own
  `error` object carries a quota marker; a bare `429` is not a wall. Archived,
  missing, finished, active, and differently-errored chats are skipped, as is a
  `continue` that is already running. The `resumed` stamp is written only for
  chats whose process actually spawned (`on_sent`), and a spawn failure keeps
  the chat queued.
- **Auto-Resume off still mutated state.** Disabled (`lane/auto_resume.flag`
  containing `0`; absent or non-zero means enabled) now means no lockout purge,
  no `continue`, and no queue/stamp mutation. It still clears only the five
  `drafts.sqlite` lockout keys (`free-limit`, `go-upsell`, `free_usage_limit`,
  `usage_limit`, `quota_exceeded`).
- **Stale wall could resume an answered wall.** `wall_generation` bumps on every
  new log/relay wall and on the startup rescue; only a confirmed new address
  (changed Tor exit, verified custom node, new WARP `/64`) stamps
  `handled_wall_generation`. Handled walls close without inventing `resumed`,
  and a WARP rotation that lands on the same `/64` never sends `continue`.
  Startup rescue only queues stuck chats from the last 12 hours when rotation is
  not paused (already handled chats retry after 15 minutes) and never sends on
  the old limited address.
- **Rotation latched on the wrong failures.** Walls measured near a fallback
  dial (±5 s of `fallback.flag`) no longer count as failed hops; walls on Tor or
  custom never count against WARP's failed-hop latch (four fast Tor/custom walls
  take a 2-minute breather); two fresh WARP free walls move to Tor when ready or
  take the 20-minute breather. A rotation that yields no new IPv6 egress pauses
  retries for 90 seconds; two consecutive failed or same-`/64` hops pause
  auto-rotation for 2 minutes.
- **Requests in the reconnect gap and WARP repair.** `_connect_upstream` holds a
  request up to 30 seconds while a fresh `keeper.pause` rotation is running,
  repairs WARP at most once per request (one attempt per 20 s) only when no
  tunnel is active and no rotation is running, and retries within a 12-second
  budget after a successful repair instead of failing every request or stalling
  on a dead repair.
- **Strict fail-closed leaked through fallbacks.** Tor and custom own the request
  and never fall through to WARP or a direct dial; strict mode fails closed
  before any fallback. In TUN scope, OpenCode hosts use the pinned edge with
  `bind_local=False`, non-OpenCode hosts use TUN only while
  `edge_pool.health_gate()` is healthy, and isolated WARP uses `127.0.0.1:40000`
  only. `_repair_warp_tunnel` is limited to `warp`/`clean`, checks the isolated
  listener or a connected TUN with local IPv6, and repairs a missing
  registration before forcing WireGuard and reconnecting.
- **Edge cache races and seed pollution.** `lane/edge_pool.json` is protected by
  a cross-process lock (`edge_pool.json.lock`, 10 s Windows polling timeout /
  `flock`) and atomic unique temp writes; `validated_pool()` prefers validated
  health, then stale validated, and only falls back to seeds through the labelled
  bootstrap path. Validation and negative runtime feedback stay paused while the
  WARP health gate is closed; 2-minute runtime cooldowns do not rewrite validated
  status.
- **Stale pause and non-atomic shared state.** `keeper.pause` is guarded by
  `keeper.pause.lock` with `until`/`reason`/`pid`/`token`; nested same-thread
  calls reuse the lease and cleanup only removes an expired/matching token owned
  by the same process. Guard state, edge cache, relay config/snapshot, desktop
  brand state, and dashboard edge overrides are written atomically under locks
  (and corrupt guard state resets its offset to the end of the log). Logs rotate
  at 1 MiB and appends are serialized across threads/processes.
- **Watchdog killed the wrong process or trusted `schtasks`.** It now treats a
  worker as fresh only with mutex + heartbeat under 240 s, skips missing/disabled
  tasks and `workers_off.flag`, kills only `python.exe`/`pythonw.exe` running
  this install's worker script or `--worker <name>`, starts via the existing
  task, and verifies mutex + fresh heartbeat (10 × 1 s) instead of trusting the
  task exit code.
- **Firewall kill-switch covered only the CLI.** Two outbound rules
  (`OUC_LEAKGUARD_CLI`, `OUC_LEAKGUARD_DESKTOP`) cover both executables and block
  only public ranges (loopback/LAN stay reachable) on `profile=any`; install
  clears old rules first and rolls back if the second install fails, remove
  verifies and fails if a rule survives, and `status` exits `0` only when a rule
  exists.
- **Custom endpoint accepted malformed input and unverified heals.** Endpoints
  must be a bare `host:port` (IPv4, hostname, or bracketed IPv6, port 1–65535);
  schemes, paths, credentials, whitespace, and metacharacters are rejected.
  `set_custom_endpoint` rejects `unable`/`mitm` after connect, and auto-heal only
  runs on `warp`/`clean`, tries the fastest top candidates, and accepts one only
  after proving WARP connected + isolated listener + real TUN egress.
- **Tor/custom lanes launched on unverified upstreams.** `zen_lane` performs a
  real Tor/custom probe (or socks5 handshake for socks5 nodes), fails closed in
  strict mode when the upstream is unavailable, tries a non-destructive WARP
  repair before failing in strict WARP, and passes ephemeral proxy env +
  `--proxy-server`/`--standalone` when spawning the client.
- **Relay accepted broken requests and could mark truncated streams complete.**
  `zen_relay` validates `Content-Length`/chunked/truncation, rejects malformed or
  negative lengths and bodies over 32 MiB with `400`, logs `IncompleteRead` /
  upstream stream errors and closes the client connection without a fake
  terminator. `--wire`/`--unwire` exit `1` for unreadable/invalid/non-object
  client config and leave it untouched; client config is read as `utf-8-sig` and
  written atomically as plain UTF-8, and the first-wire `client_patch.json`
  snapshot is never overwritten by later wires.
- **Uninstall/repair could leave pieces behind.** The installer removes
  `workers_off.flag`, keeps the Run-key fallback only for tasks that failed to
  register, installs firewall rules when elevated, and re-wires + runs `doctor`;
  the uninstaller writes `workers_off.flag` first, removes tasks + Run entries,
  unwires the relay, strips service proxy env and `service.json` keys, removes
  both firewall rules and the data root with verification, and exits `1` on any
  failure. `doctor` now exits `1` when any check is marked `[X]`.
- **Desktop copy patch could lose its baseline or run while the app held the
  archive.** State lives in `desktop/` (`state.json`, original-header
  `header.bin`, `wanted.flag`, `restore.flag`, `brand.lock`, `brand.log`) with
  lock + atomic write + read-back verification; the baseline is never taken from
  a patched archive, integrity-fuse builds are refused, open-app apply/restore
  records persistent intent flags, and the keeper runs `sync` on startup, every
  900 s, or immediately when an intent/archive mismatch is detected.
- **Auto-Repair raced user actions and ignored disabled workers.** It now uses
  the shared non-blocking action lock, checks `workers_off.flag`/`task_enabled`,
  caps actions at 6 per hour with per-action cooldowns (start keeper 120 s,
  restart keeper 600 s, connect WARP 180 s, hop 300 s, repair WARP 900 s), and
  `repair_warp` only after fallback >10 min plus `errors_5m >= 4`. Startup also
  restarts a keeper/guard whose mutex is held but heartbeat is stale. Switching
  to a custom pool refuses a dead listener before saving config, and
  `deep_reset_identity` remains DB/chat-safe.

### Changed

- **Dashboard.** Protection controls now cover Keeper, Zen Guard, Desktop App
  Proxy, Firewall kill-switch, Strict fail-closed, Auto-Resume, Auto-Repair, and
  Auto-start at Windows sign-in; Maintenance offers Deep reset identity, Fix
  WARP / clear MITM, Fix port conflict, Install / repair system, Open data
  folder, Copy diagnostics, and Uninstall. Log tabs tail Guards, Keeper, OpenCode,
  Proxy, and Blacklist; the health panel has **Fix everything**. Proxy
  credentials are redacted before display/log/diagnostics, Copy has a WebView2
  clipboard fallback, and the WebView API is guarded by a per-launch token.
- **WARP mode ownership.** A running mode pinned by the Cloudflare WARP client
  (`consumer_overrides`) is no longer overwritten on every keeper tick; the
  keeper aligns the saved scope to the client-owned mode once.
- **Docs.** README, architecture, and relay docs now describe the local model
  relay on `127.0.0.1:41988` separately from the optional VPS `blockrelay.py`,
  replace the stale `42914` port with `41987`/`41988`, correct the lockout-key
  wording to the five `drafts.sqlite` keys, and document the new hardening state,
  invariants, and tests.

### Added

- `src/ouc_firewall.py` rules `OUC_LEAKGUARD_CLI` + `OUC_LEAKGUARD_DESKTOP` and
  the dashboard firewall toggle.
- `lane/auto_repair.json` / `lane/auto_repair.log`, `lane/auto_resume.flag`,
  `lane/watchdog.log`, `lane/proxy.log`, `lane/relay_budget.json`,
  `lane/relay_wall.json`, `lane/fallback.flag`, `lane/edge_pool.json.lock`,
  `guard/state.json.lock`, `keeper.pause.lock`, and `desktop/` brand state.
- `desktop_brand.py sync` and deferred `wanted.flag`/`restore.flag` handling.
- `ouc_common` helpers for credential redaction, atomic writes, cross-process
  locks, rotating logs, task-enabled checks, and service/model-relay wiring.
- 493 unit tests total, adding `tests/test_hardening.py` and extending
  `test_auto_resume.py`, `test_desktop_brand.py`, `test_edge_pool.py`,
  `test_guard_pause.py`, `test_relay_route.py`, `test_reliability.py`, and
  `test_watchdog.py`.

## 5.0

Renamed to Switchback. The install folder and the scheduled task names keep the
old `opencode-unlimited` spelling so an existing install upgrades in place; only
the product name, the executable, and the window title changed.

### Fixed

- **Rotation on Tor and custom pools.** The guard held every rotation back while
  a response was still streaming. That is only true on WARP, where a reconnect
  resets every live socket; a new circuit or proxy node leaves open streams
  alone. The quiet-window rule is now WARP and Clean only.
- **Auto-start would not stay off.** When task registration was refused the
  installer fell back to `HKCU\...\Run` values, and nothing removed them later.
  Deleting the tasks then still started Keeper and Guard at the next logon. Both
  storage paths are cleared together now, the Watchdog task is included, and a
  refused disable is reported instead of claimed as a success.
- **Doctor on IPv4 exits.** An IPv4 egress on Tor or a custom pool is expected
  and is no longer reported as a broken `/64` rotation.

### Changed

- README rewritten. The duplicated v3.0 section, the stale "Tor exits are
  refused" line, and the broken UTF-8 in two tables are gone.
- `install.sh` fetches from this repository instead of the removed GitHub
  mirror.
- Frozen build accepts `--worker watchdog`, so the packaged app can run the
  recovery agent without the Python sources.

## 4.0

- Two-lane block relay in `relay/`: `prefix`, `warpgate`, and `hybrid`.
- WarpGate pool for operators without an IPv6 allocation.
- Guard falls back to Tor when the WARP allowance stops following the rotated
  address, instead of parking rotation until the reset.
- Relay wall pickup through `lane/relay_wall.json`.
- Redesigned dashboard.
