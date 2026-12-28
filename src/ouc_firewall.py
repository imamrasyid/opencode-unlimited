"""Optional Windows Defender Firewall kill-switch rules for OpenCode binaries."""

from __future__ import annotations

import os
import sys

from ouc_common import (
    FW_RULE_PREFIX,
    find_opencode_cli,
    find_opencode_desktop,
    is_admin,
    run_hidden,
)

CLI_RULE_NAME = f"{FW_RULE_PREFIX}CLI"
DESKTOP_RULE_NAME = f"{FW_RULE_PREFIX}DESKTOP"
RULE_NAMES = (CLI_RULE_NAME, DESKTOP_RULE_NAME)
_PUBLIC_RANGES = (
    "0.0.0.0-9.255.255.255,"
    "11.0.0.0-126.255.255.255,"
    "128.0.0.0-172.15.255.255,"
    "172.32.0.0-192.167.255.255,"
    "192.169.0.0-255.255.255.255,"
    "2000::/3"
)


def _rule_exists(rule_name: str) -> bool:
    try:
        res = run_hidden(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
            timeout=6.0,
        )
        return res.returncode == 0 and rule_name in (res.stdout or "")
    except Exception:
        return False


def is_killswitch_installed() -> bool:
    """Return True if any Switchback leak-guard firewall rule exists."""
    return any(_rule_exists(name) for name in RULE_NAMES)


def _target_binaries() -> list[tuple[str, str]]:
    targets: list[tuple[str, str]] = []
    seen: set[str] = set()
    cli = find_opencode_cli()
    if cli and cli.lower().endswith(".exe"):
        key = os.path.normcase(cli)
        seen.add(key)
        targets.append((CLI_RULE_NAME, cli))
    desktop = find_opencode_desktop()
    if desktop and desktop.lower().endswith(".exe"):
        key = os.path.normcase(desktop)
        if key not in seen:
            seen.add(key)
            targets.append((DESKTOP_RULE_NAME, desktop))
    return targets


def install_killswitch() -> tuple[bool, str]:
    """Install outbound non-loopback/non-LAN block rules for OpenCode binaries."""
    if not is_admin():
        return False, "administrator privileges required for firewall kill-switch"

    targets = _target_binaries()
    if not targets:
        return False, "OpenCode CLI/Desktop .exe not found (skipping program firewall rules)"

    removed, remove_msg = remove_killswitch()
    if not removed:
        return False, f"could not clear existing firewall rules: {remove_msg}"

    installed: list[str] = []
    for rule_name, binary in targets:
        command = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=out",
            "action=block",
            f"program={binary}",
            f"remoteip={_PUBLIC_RANGES}",
            "profile=any",
            "enable=yes",
            "description=Switchback: force OpenCode traffic through localhost zen-proxy/WARP",
        ]
        try:
            res = run_hidden(command, timeout=10.0)
        except Exception as exc:
            remove_killswitch()
            return False, f"failed to install {rule_name}: {exc}"
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip() or "netsh failed"
            remove_killswitch()
            return False, f"failed to install {rule_name}: {detail}"
        installed.append(f"{rule_name} for {binary}")
    return True, "installed " + ", ".join(installed)


def remove_killswitch() -> tuple[bool, str]:
    """Remove Switchback leak-guard firewall rules and verify the result."""
    if not is_admin():
        return False, "administrator privileges required to remove firewall rules"
    removed: list[str] = []
    failures: list[str] = []
    for rule_name in RULE_NAMES:
        if not _rule_exists(rule_name):
            continue
        try:
            res = run_hidden(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                timeout=8.0,
            )
        except Exception as exc:
            failures.append(f"{rule_name}: {exc}")
            continue
        if res.returncode != 0 and _rule_exists(rule_name):
            detail = (res.stderr or res.stdout or "").strip() or f"exit {res.returncode}"
            failures.append(f"{rule_name}: {detail}")
            continue
        removed.append(rule_name)
    if failures:
        return False, "failed to remove firewall rule(s): " + "; ".join(failures)
    if removed:
        return True, "removed rule(s) " + ", ".join(removed)
    return True, "no firewall rules to remove"


def main() -> int:
    action = sys.argv[1].lower() if len(sys.argv) > 1 else "status"
    if action == "install":
        ok, msg = install_killswitch()
    elif action == "remove":
        ok, msg = remove_killswitch()
    elif action == "status":
        ok = is_killswitch_installed()
        msg = "installed" if ok else "not installed"
    else:
        print("Usage: ouc_firewall.py [install|remove|status]", file=sys.stderr)
        return 2
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
