"""Local OpenAI-compatible relay that carries model traffic over the lane.

The OpenCode client opens its own TLS connections and ignores proxy
environment variables, so a rotating egress only matters if the client is
pointed at an address that does the dialling. This relay is that address: it
speaks the OpenAI HTTP shape on loopback and forwards every call to the
inference host through the selected egress route.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ouc_common import (
    CLIENT_CONFIG_FILE,
    LANE_DIR,
    RELAY_BASE_URL,
    RELAY_PORT,
    SERVICE_PROXY_PORT,
    append_log,
    atomic_write_text,
    ensure_dirs,
)
from zen_proxy import _connect_upstream, build_warp_state

UPSTREAM_HOST = "opencode.ai"
UPSTREAM_PORT = 443
UPSTREAM_PREFIX = "/inference/openai/v1"
RELAY_LOG_FILE = LANE_DIR / "relay.log"
# The client's provider entry as it looked before the relay touched it. Without
# this, turning the lane off leaves a baseURL pointing at a port that is no
# longer listening and the client cannot reach any model at all.
CLIENT_SNAPSHOT_FILE = LANE_DIR / "client_patch.json"
# Written when the inference host answers with the free allowance instead of a
# completion. The guard watches this file because the relay sees the status and
# the body, while the tunnel it replaces never could.
WALL_FILE = LANE_DIR / "relay_wall.json"

CONNECT_TIMEOUT = 20.0
READ_TIMEOUT = 180.0
# One retry covers the gap between a WARP reconnect returning and its new
# address being usable. More than that just makes a real outage feel slower.
CONNECT_ATTEMPTS = 2
CONNECT_PAUSE = 0.8
MAX_BODY = 32 * 1024 * 1024
# Enough of the body to hold the error object, small enough that a normal
# completion is never held in memory just to be scanned.
WALL_SCAN_BYTES = 8192
WALL_MARKERS = (
    b"freeusagelimiterror",
    b"free usage limit",
    b"usage limit reached",
    b"exceeded your current quota",
    b"credits exhausted",
    b"resource_exhausted",
)

# These messages mean the client config could not be read or was malformed,
# not that it merely had nothing for the relay to undo. ``main`` turns them
# into a non-zero exit so uninstall and the dashboard can report the failure
# instead of treating a broken config as already restored.
_CLIENT_CONFIG_ERROR_MARKERS = (
    "client config could not",
    "client config is not valid JSON",
    "client config is not a JSON object",
)

_WARP_STATE = None
_WARP_LOCK = threading.Lock()

_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "accept-encoding",
}


def upstream_target(path: str) -> str:
    """Map a loopback API path onto the inference host's path.

    The provider entry in the client config uses ``http://127.0.0.1:<port>/v1``
    as its base, so every request arrives as ``/v1/...`` and leaves as
    ``/inference/openai/v1/...``.
    """
    if path.startswith("/v1/") or path == "/v1":
        rest = path[len("/v1") :]
        return UPSTREAM_PREFIX + rest
    return UPSTREAM_PREFIX + "/" + path.lstrip("/")


def wall_hit(status: int, body_prefix: bytes) -> bool:
    """True when a response is the free allowance rather than a completion."""
    if status not in (403, 429):
        return False
    low = body_prefix.lower()
    return any(marker in low for marker in WALL_MARKERS)


def record_wall(status: int) -> None:
    """Leave the wall where the guard can find it, with when it happened."""
    try:
        atomic_write_text(
            WALL_FILE,
            json.dumps({"ts": int(time.time()), "status": status}),
            encoding="utf-8",
        )
    except OSError:
        pass


RELAY_BUDGET_FILE = LANE_DIR / "relay_budget.json"
_BUDGET_LOCK = threading.Lock()


def get_relay_budget() -> dict:
    """Return the current relay request/byte budget and rate-limit header snapshot."""
    try:
        if RELAY_BUDGET_FILE.is_file():
            return json.loads(RELAY_BUDGET_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {"requests": 0, "bytes": 0, "last_status": 0, "remaining": None, "ts": 0}


def record_relay_budget(status: int, sent_bytes: int, headers: list[tuple[str, str]] | None = None) -> None:
    """Update the proactive relay budget counter and any rate-limit header signals."""
    remaining: int | None = None
    if headers:
        for k, v in headers:
            if k.lower() in ("x-ratelimit-remaining", "ratelimit-remaining", "x-ratelimit-remaining-requests"):
                try:
                    remaining = int(str(v).strip())
                except ValueError:
                    pass
                break
    with _BUDGET_LOCK:
        cur = get_relay_budget()
        cur["requests"] = int(cur.get("requests", 0)) + 1
        cur["bytes"] = int(cur.get("bytes", 0)) + max(0, int(sent_bytes))
        cur["last_status"] = int(status)
        if remaining is not None:
            cur["remaining"] = remaining
        cur["ts"] = int(time.time())
        try:
            atomic_write_text(RELAY_BUDGET_FILE, json.dumps(cur), encoding="utf-8")
        except OSError:
            pass


def open_upstream(host: str, port: int) -> socket.socket:
    """Open a raw connection through the selected egress route.

    The proxy's own opener is reused so the relay holds through a rotation and
    repairs a dropped tunnel exactly like proxied traffic does; a second dialler
    would drift from those rules the first time one of them changed.
    """
    global _WARP_STATE
    with _WARP_LOCK:
        if _WARP_STATE is None:
            _WARP_STATE, _edge = build_warp_state()
        state = _WARP_STATE
    return _connect_upstream(host, port, state)


def _tls_socket() -> ssl.SSLSocket:
    raw = open_upstream(UPSTREAM_HOST, UPSTREAM_PORT)
    raw.settimeout(CONNECT_TIMEOUT)
    ctx = ssl.create_default_context()
    tls = ctx.wrap_socket(raw, server_hostname=UPSTREAM_HOST)
    tls.settimeout(READ_TIMEOUT)
    return tls


def _connect_with_retry() -> ssl.SSLSocket:
    """Dial the inference host, giving a just-reconnected tunnel a second look.

    The lane reconnects WARP and then publishes its new address a beat later, so
    the first dial after a rotation can fail on a route that is already working.
    A client that sees that failure reports "endpoint unavailable" and backs
    off for minutes; a short retry here costs one second instead.
    """
    last: Exception | None = None
    for attempt in range(CONNECT_ATTEMPTS):
        try:
            return _tls_socket()
        except Exception as exc:
            last = exc
            if attempt + 1 < CONNECT_ATTEMPTS:
                time.sleep(CONNECT_PAUSE)
    raise last if last is not None else OSError("no upstream connection")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "switchback-relay"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        # The lane log is the record; the default stderr line is noise the
        # background task has nowhere to put.
        pass

    def do_GET(self) -> None:
        self._forward("GET")

    def do_POST(self) -> None:
        self._forward("POST")

    def do_DELETE(self) -> None:
        self._forward("DELETE")

    def do_PUT(self) -> None:
        self._forward("PUT")

    # ---------------------------------------------------------------- helpers

    def _send_json(self, status: int, payload: dict) -> None:
        blob = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(blob)))
        self.end_headers()
        try:
            self.wfile.write(blob)
            self.wfile.flush()
        except OSError:
            pass

    def _read_exact(self, size: int) -> bytes:
        """Read exactly ``size`` bytes or fail instead of silently truncating."""
        out = bytearray()
        while len(out) < size:
            chunk = self.rfile.read(size - len(out))
            if not chunk:
                raise ValueError("request body truncated")
            out += chunk
        return bytes(out)

    def _read_chunked(self) -> bytes:
        out = bytearray()
        while True:
            line = self.rfile.readline(65537)
            if not line:
                raise ValueError("request body truncated")
            if len(line) > 65536 or not line.endswith(b"\n"):
                raise ValueError("malformed chunk header")
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                raise ValueError("malformed chunk header")
            if size < 0:
                raise ValueError("malformed chunk header")
            if size == 0:
                while True:
                    trailer = self.rfile.readline(65537)
                    if not trailer:
                        raise ValueError("request body truncated")
                    if trailer in (b"\r\n", b"\n"):
                        break
                    if len(trailer) > 65536 or not trailer.endswith(b"\n"):
                        raise ValueError("malformed chunk header")
                break
            if len(out) + size > MAX_BODY:
                raise ValueError("request body too large")
            out += self._read_exact(size)
            if self._read_exact(2) != b"\r\n":
                raise ValueError("malformed chunk terminator")
        return bytes(out)

    def _read_body(self) -> bytes:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            return self._read_chunked()
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("malformed Content-Length")
        if length < 0 or length > MAX_BODY:
            raise ValueError("request body too large")
        return self._read_exact(length) if length else b""

    def _request_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        for key, value in self.headers.items():
            if key.lower() in _HOP_HEADERS:
                continue
            headers[key] = value
        headers["Host"] = UPSTREAM_HOST
        # The response is copied as it arrives, so the upstream connection is
        # opened per request and closed at the end of it.
        headers["Connection"] = "close"
        return headers

    def _write_chunk(self, data: bytes) -> None:
        self.wfile.write(f"{len(data):X}\r\n".encode("ascii"))
        self.wfile.write(data)
        self.wfile.write(b"\r\n")
        self.wfile.flush()

    # ---------------------------------------------------------------- forward

    def _forward(self, method: str) -> None:
        if self.path.split("?", 1)[0] == "/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "upstream": f"https://{UPSTREAM_HOST}{UPSTREAM_PREFIX}",
                    "port": RELAY_PORT,
                },
            )
            return

        try:
            body = self._read_body()
        except ValueError as exc:
            self._send_json(
                400, {"error": {"type": "RelayError", "message": str(exc)}}
            )
            return
        except OSError as exc:
            append_log(RELAY_LOG_FILE, f"{method} request body read failed: {exc}")
            self._send_json(
                400,
                {
                    "error": {
                        "type": "RelayError",
                        "message": f"request body could not be read: {exc}",
                    }
                },
            )
            return

        target = upstream_target(self.path.split("?", 1)[0])
        if "?" in self.path:
            target += "?" + self.path.split("?", 1)[1]
        started = time.time()

        conn = None
        try:
            conn = http.client.HTTPConnection(
                UPSTREAM_HOST, UPSTREAM_PORT, timeout=READ_TIMEOUT
            )
            conn.sock = _connect_with_retry()
            conn.request(
                method,
                target,
                body=body if body else None,
                headers=self._request_headers(),
            )
            resp = conn.getresponse()
        except Exception as exc:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            append_log(RELAY_LOG_FILE, f"{method} {target} failed: {exc}")
            self._send_json(
                502,
                {
                    "error": {
                        "type": "RelayError",
                        "message": f"The selected egress could not reach "
                        f"{UPSTREAM_HOST}: {exc}",
                    }
                },
            )
            return

        prefix = bytearray()
        sent = 0
        stream_error = ""
        client_gone = False
        chunked = resp.length is None

        class _ClientGone(Exception):
            pass

        def _capture(data: bytes) -> None:
            if len(prefix) < WALL_SCAN_BYTES and data:
                prefix.extend(data[: WALL_SCAN_BYTES - len(prefix)])

        def _write_payload(data: bytes) -> None:
            nonlocal sent
            if not data:
                return
            if chunked:
                self._write_chunk(data)
            else:
                self.wfile.write(data)
                self.wfile.flush()
            sent += len(data)

        def _send_headers() -> None:
            self.send_response(resp.status, resp.reason)
            for key, value in resp.getheaders():
                if key.lower() in _HOP_HEADERS:
                    continue
                self.send_header(key, value)
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            else:
                self.send_header("Content-Length", str(resp.length))
            self.end_headers()

        def _client_io(callback) -> None:
            try:
                callback()
            except OSError as exc:
                raise _ClientGone() from exc

        completed = False
        try:
            try:
                _client_io(_send_headers)
            except _ClientGone:
                client_gone = True
                self.close_connection = True
            else:
                while True:
                    try:
                        chunk = resp.read(65536)
                    except http.client.IncompleteRead as exc:
                        partial = bytes(getattr(exc, "partial", b"") or b"")
                        if partial:
                            _capture(partial)
                            try:
                                _client_io(lambda p=partial: _write_payload(p))
                            except _ClientGone:
                                client_gone = True
                        expected = getattr(exc, "expected", None)
                        stream_error = f"IncompleteRead: got {len(partial)} bytes"
                        if expected is not None:
                            stream_error += f", missing {expected}"
                        self.close_connection = True
                        break
                    except (http.client.HTTPException, OSError, ValueError) as exc:
                        stream_error = f"{type(exc).__name__}: {exc}"
                        self.close_connection = True
                        break
                    if not chunk:
                        remaining = resp.length
                        if not chunked and remaining is not None and remaining > 0:
                            # http.client returns b"" on an early EOF with a
                            # Content-Length body instead of raising; the
                            # missing byte count is still on the response.
                            stream_error = (
                                f"IncompleteRead: missing {remaining} bytes"
                            )
                            self.close_connection = True
                        else:
                            completed = True
                        break
                    _capture(chunk)
                    try:
                        _client_io(lambda c=chunk: _write_payload(c))
                    except _ClientGone:
                        client_gone = True
                        self.close_connection = True
                        break
                if completed and chunked and not client_gone:
                    try:
                        _client_io(
                            lambda: (
                                self.wfile.write(b"0\r\n\r\n"),
                                self.wfile.flush(),
                            )
                        )
                    except _ClientGone:
                        client_gone = True
                        self.close_connection = True
        finally:
            try:
                conn.close()
            except Exception:
                pass

        walled = wall_hit(resp.status, bytes(prefix))
        if walled:
            record_wall(resp.status)
        record_relay_budget(resp.status, sent, resp.getheaders())
        note = ""
        if client_gone:
            note = " [client closed]"
        elif stream_error:
            note = f" [stream error: {stream_error}]"
        append_log(
            RELAY_LOG_FILE,
            f"{method} {target} -> {resp.status} {sent}B in "
            f"{int((time.time() - started) * 1000)}ms"
            + (" [limit]" if walled else "")
            + note,
        )


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_relay_server(port: int = RELAY_PORT) -> tuple[ThreadingHTTPServer, int]:
    """Bind the relay and serve it on a background thread."""
    ensure_dirs()
    server = _Server(("127.0.0.1", port), _Handler)
    bound = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, bound


def relay_url(port: int = RELAY_PORT) -> str:
    return f"http://127.0.0.1:{port}/v1"


def _load_client_config() -> tuple[dict | None, str]:
    """Read the client config, or return None and why it could not be used."""
    try:
        cfg = json.loads(CLIENT_CONFIG_FILE.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {}, ""
    except OSError as exc:
        return None, f"client config could not be read: {exc}"
    except ValueError as exc:
        return None, f"client config is not valid JSON: {exc}"
    if not isinstance(cfg, dict):
        return None, "client config is not a JSON object"
    return cfg, ""


def _write_client_config(cfg: dict) -> str:
    """Write the client config atomically as plain UTF-8, keeping unrelated keys."""
    try:
        atomic_write_text(
            CLIENT_CONFIG_FILE,
            json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        return f"client config could not be written: {exc}"
    return ""


def _save_client_snapshot(cfg: dict) -> None:
    """Remember the provider entry as it was before the first wire.

    Only the first run writes it: later wires would otherwise record the relay
    address itself and restore the client to a dead port.
    """
    if CLIENT_SNAPSHOT_FILE.is_file():
        return
    providers = cfg.get("provider")
    if not isinstance(providers, dict):
        providers = {}
    entry = providers.get("opencode")
    payload = {
        "had_provider": "provider" in cfg,
        "had_entry": isinstance(entry, dict),
        "entry": entry if isinstance(entry, dict) else None,
    }
    try:
        atomic_write_text(
            CLIENT_SNAPSHOT_FILE,
            json.dumps(payload, indent=2),
            encoding="utf-8",
        )
    except OSError:
        pass


def wire_client(base_url: str = RELAY_BASE_URL) -> str:
    """Point the client's provider entry at this relay.

    Only the transport is replaced. The provider keeps the model catalogue the
    client already ships, so a new free model reaches the app without another
    config edit. The file is read with ``utf-8-sig`` and written as plain UTF-8:
    a byte-order mark makes the client reject the whole config.
    """
    cfg, err = _load_client_config()
    if cfg is None:
        return err
    _save_client_snapshot(cfg)

    providers = cfg.get("provider")
    if not isinstance(providers, dict):
        providers = {}
    entry = providers.get("opencode")
    if not isinstance(entry, dict):
        entry = {}
    # A provider definition that names its own package loses the built-in
    # model catalogue; the relay only needs the address to change.
    entry.pop("npm", None)
    options = entry.get("options")
    if not isinstance(options, dict):
        options = {}
    options["baseURL"] = base_url
    options.setdefault("apiKey", "public")
    entry["options"] = options
    providers["opencode"] = entry
    cfg["provider"] = providers

    err = _write_client_config(cfg)
    if err:
        return err
    return f"opencode provider -> {base_url}"


def unwire_client() -> str:
    """Put the client's provider entry back the way the relay found it.

    Called when the lane is switched off, when the app exits and when it starts
    with the lane already off, so the client keeps working against whatever
    provider it had before. A config that never saw a wire is left alone.
    """
    cfg, err = _load_client_config()
    if cfg is None:
        return err
    providers = cfg.get("provider")
    if not isinstance(providers, dict):
        return "client config was never wired"

    entry = providers.get("opencode")
    changed = False
    snapshot: dict = {}
    if CLIENT_SNAPSHOT_FILE.is_file():
        try:
            raw = json.loads(CLIENT_SNAPSHOT_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                snapshot = raw
        except (OSError, ValueError):
            snapshot = {}

    if "entry" in snapshot:
        original = snapshot.get("entry")
        if snapshot.get("had_entry") and isinstance(original, dict):
            if providers.get("opencode") != original:
                providers["opencode"] = original
                changed = True
        elif isinstance(entry, dict) and entry:
            providers.pop("opencode", None)
            changed = True
    elif isinstance(entry, dict) and entry:
        # No snapshot: drop only what a wire would have added, and only when it
        # still points at loopback, so a hand-edited provider survives.
        options = entry.get("options")
        if isinstance(options, dict):
            base = str(options.get("baseURL", ""))
            if "127.0.0.1" in base or "localhost" in base:
                options.pop("baseURL", None)
                if options.get("apiKey") == "public":
                    options.pop("apiKey", None)
                if options:
                    entry["options"] = options
                else:
                    entry.pop("options", None)
                changed = True
            if not entry:
                providers.pop("opencode", None)

    # Older builds wrote the lane address under whatever provider key the user
    # had, so any remaining loopback baseURL on one of our own ports is ours to
    # remove: nothing else in the client listens there.
    ours = (f"127.0.0.1:{RELAY_PORT}", f"127.0.0.1:{SERVICE_PROXY_PORT}",
            f"localhost:{RELAY_PORT}", f"localhost:{SERVICE_PROXY_PORT}")
    for key, other in list(providers.items()):
        if not isinstance(other, dict):
            continue
        opts = other.get("options")
        if not isinstance(opts, dict):
            continue
        base = str(opts.get("baseURL", ""))
        if any(addr in base for addr in ours):
            opts.pop("baseURL", None)
            if opts.get("apiKey") == "public":
                opts.pop("apiKey", None)
            if opts:
                other["options"] = opts
            else:
                other.pop("options", None)
            if not other:
                providers.pop(key, None)
            changed = True

    if not providers and not snapshot.get("had_provider"):
        cfg.pop("provider", None)

    if changed:
        err = _write_client_config(cfg)
        if err:
            return err
    try:
        CLIENT_SNAPSHOT_FILE.unlink(missing_ok=True)
    except OSError:
        pass
    return "opencode provider restored" if changed else "client config was never wired"


def _client_config_error(message: str) -> bool:
    return any(marker in message for marker in _CLIENT_CONFIG_ERROR_MARKERS)


def main(argv: list[str] | None = None) -> int:
    import sys

    args = list(sys.argv[1:] if argv is None else argv)
    if "--wire" in args:
        message = wire_client()
        print(message)
        return 1 if _client_config_error(message) else 0
    if "--unwire" in args:
        message = unwire_client()
        print(message)
        return 1 if _client_config_error(message) else 0
    ensure_dirs()
    server, bound = start_relay_server(RELAY_PORT)
    append_log(RELAY_LOG_FILE, f"relay listening on 127.0.0.1:{bound}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
