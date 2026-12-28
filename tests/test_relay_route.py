"""The relay is the route: model calls leave over the selected egress."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "relay"))

import zen_guard
import zen_relay


class TargetMappingTests(unittest.TestCase):
    def test_a_chat_call_lands_on_the_inference_path(self) -> None:
        self.assertEqual(
            zen_relay.upstream_target("/v1/chat/completions"),
            "/inference/openai/v1/chat/completions",
        )

    def test_a_query_string_is_kept_by_the_forwarder_not_the_mapper(self) -> None:
        self.assertEqual(
            zen_relay.upstream_target("/v1/models"), "/inference/openai/v1/models"
        )


class WallDetectionTests(unittest.TestCase):
    def test_the_free_limit_is_a_wall(self) -> None:
        body = json.dumps(
            {
                "type": "error",
                "error": {
                    "type": "FreeUsageLimitError",
                    "message": "Free usage limit reached.",
                },
            }
        ).encode()

        self.assertTrue(zen_relay.wall_hit(429, body))

    def test_a_completion_is_never_a_wall(self) -> None:
        body = b'{"choices":[{"message":{"content":"live"}}]}'

        self.assertFalse(zen_relay.wall_hit(200, body))

    def test_a_server_error_is_not_charged_to_the_exit(self) -> None:
        # A 500 says the host is unwell, not that this exit spent its allowance;
        # rotating on it would burn exits for nothing.
        self.assertFalse(zen_relay.wall_hit(500, b"free usage limit"))


class RelayForwardTests(unittest.TestCase):
    """Drive the real handler against a scripted upstream socket."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._servers: list = []
        self._saved = (
            zen_relay.WALL_FILE,
            zen_relay.RELAY_LOG_FILE,
            zen_relay.RELAY_BUDGET_FILE,
            zen_relay._tls_socket,
        )
        zen_relay.WALL_FILE = self.dir / "relay_wall.json"
        zen_relay.RELAY_LOG_FILE = self.dir / "relay.log"
        zen_relay.RELAY_BUDGET_FILE = self.dir / "relay_budget.json"

    def tearDown(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()
        (
            zen_relay.WALL_FILE,
            zen_relay.RELAY_LOG_FILE,
            zen_relay.RELAY_BUDGET_FILE,
            zen_relay._tls_socket,
        ) = self._saved
        self.tmp.cleanup()

    def serve_upstream(self, response: bytes, seen: list[bytes]) -> socket.socket:
        """Listening stand-in for the inference host.

        A real TCP socket is used rather than a socketpair so the close is a
        FIN the client can read, not an abort on a half-written request.
        """
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def run() -> None:
            try:
                conn, _ = listener.accept()
                conn.settimeout(5.0)
                data = b""
                while b"\r\n\r\n" not in data:
                    part = conn.recv(65536)
                    if not part:
                        break
                    data += part
                head, _, rest = data.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1].strip())
                while len(rest) < length:
                    part = conn.recv(65536)
                    if not part:
                        break
                    rest += part
                seen.append(head + b"\r\n\r\n" + rest)
                conn.sendall(response)
                time.sleep(0.1)
                conn.close()
            except OSError:
                pass
            finally:
                listener.close()

        threading.Thread(target=run, daemon=True).start()
        return ("127.0.0.1", port)

    def dial_upstream(self, response: bytes, seen: list[bytes]):
        host, port = self.serve_upstream(response, seen)
        sock = socket.create_connection((host, port), timeout=5.0)
        sock.settimeout(5.0)
        return sock

    def call(self, path: str, body: bytes = b"{}") -> tuple[int, bytes]:
        server, port = zen_relay.start_relay_server(0)
        self._servers.append(server)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
        conn.request(
            "POST",
            path,
            body=body,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        return resp.status, payload

    def test_a_call_is_forwarded_with_its_body(self) -> None:
        seen: list[bytes] = []
        payload_body = b'{"choices":[{"text":"hi"}]}'
        reply = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: "
            + str(len(payload_body)).encode()
            + b"\r\n\r\n"
            + payload_body
        )
        zen_relay._tls_socket = lambda: self.dial_upstream(reply, seen)

        status, payload = self.call("/v1/chat/completions", b'{"model":"x"}')

        self.assertEqual(status, 200)
        self.assertEqual(payload, payload_body)
        self.assertIn(b"POST /inference/openai/v1/chat/completions", seen[0])
        self.assertIn(b'{"model":"x"}', seen[0])

    def test_a_streamed_reply_reaches_the_client_intact(self) -> None:
        seen: list[bytes] = []
        reply = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
            b"5\r\ndata:\r\n"
            b"6\r\n hello\r\n"
            b"0\r\n\r\n"
        )
        zen_relay._tls_socket = lambda: self.dial_upstream(reply, seen)

        status, payload = self.call("/v1/chat/completions")

        self.assertEqual(status, 200)
        self.assertEqual(payload, b"data: hello")

    def wait_for(self, path: Path, needle: str = "") -> str:
        """Let the handler finish its bookkeeping before reading the result.

        The response reaches the client before the wall record and log line are
        written, so the test polls instead of assuming the order.
        """
        deadline = time.time() + 3.0
        text = ""
        while time.time() < deadline:
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                text = ""
            if text and needle in text:
                return text
            time.sleep(0.05)
        return text

    def test_a_limit_reply_is_left_where_the_guard_reads_it(self) -> None:
        seen: list[bytes] = []
        body = (
            b'{"type":"error","error":{"type":"FreeUsageLimitError",'
            b'"message":"Free usage limit reached."}}'
        )
        reply = (
            b"HTTP/1.1 429 Too Many Requests\r\n"
            b"Content-Type: application/json\r\n"
            + b"Content-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        zen_relay._tls_socket = lambda: self.dial_upstream(reply, seen)

        status, _payload = self.call("/v1/chat/completions")

        self.assertEqual(status, 429)
        wall = json.loads(self.wait_for(zen_relay.WALL_FILE))
        self.assertEqual(wall["status"], 429)
        self.assertGreater(wall["ts"], 0)
        self.assertIn("[limit]", self.wait_for(zen_relay.RELAY_LOG_FILE, "[limit]"))
        self.assertEqual(list(self.dir.glob("*.tmp")), [])

    def test_a_dead_lane_answers_with_a_retryable_error(self) -> None:
        zen_relay._tls_socket = mock.Mock(side_effect=ConnectionError("circuit dead"))

        status, payload = self.call("/v1/chat/completions")

        self.assertEqual(status, 502)
        self.assertIn(b"RelayError", payload)

    def test_a_truncated_content_length_body_is_logged_and_budgeted(self) -> None:
        seen: list[bytes] = []
        reply = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 10\r\n\r\n"
            b"short"
        )
        zen_relay._tls_socket = lambda: self.dial_upstream(reply, seen)
        server, port = zen_relay.start_relay_server(0)
        self._servers.append(server)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
        conn.request(
            "POST",
            "/v1/chat/completions",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        with self.assertRaises(http.client.IncompleteRead) as caught:
            resp.read()
        conn.close()

        self.assertEqual(caught.exception.partial, b"short")
        log = self.wait_for(zen_relay.RELAY_LOG_FILE, "[stream error:")
        self.assertIn("IncompleteRead", log)
        budget = json.loads(self.wait_for(zen_relay.RELAY_BUDGET_FILE))
        self.assertEqual(budget["requests"], 1)
        self.assertEqual(budget["last_status"], 200)
        self.assertEqual(budget["bytes"], 5)

    def test_a_truncated_chunked_stream_is_not_terminated_as_complete(self) -> None:
        seen: list[bytes] = []
        reply = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n"
        )
        zen_relay._tls_socket = lambda: self.dial_upstream(reply, seen)
        server, port = zen_relay.start_relay_server(0)
        self._servers.append(server)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
        conn.request("POST", "/v1/chat/completions", body=b"{}")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        with self.assertRaises(http.client.IncompleteRead) as caught:
            resp.read()
        conn.close()

        self.assertEqual(caught.exception.partial, b"hello")
        log = self.wait_for(zen_relay.RELAY_LOG_FILE, "[stream error:")
        self.assertIn("IncompleteRead", log)
        budget = json.loads(self.wait_for(zen_relay.RELAY_BUDGET_FILE))
        self.assertEqual(budget["requests"], 1)
        self.assertEqual(budget["last_status"], 200)
        self.assertEqual(budget["bytes"], 5)


class _ShortReader:
    """Returns at most ``cap`` bytes per read, like a fragmented socket."""

    def __init__(self, data: bytes, cap: int = 2) -> None:
        self._buf = io.BytesIO(data)
        self._cap = cap

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = self._cap
        return self._buf.read(min(size, self._cap))

    def readline(self, size: int = -1) -> bytes:
        return self._buf.readline(size)


class RequestBodyReadingTests(unittest.TestCase):
    def handler(self, body: bytes, headers: dict[str, str], cap: int = 2):
        handler = object.__new__(zen_relay._Handler)
        handler.rfile = _ShortReader(body, cap=cap)
        handler.headers = headers
        return handler

    def test_content_length_body_survives_short_reads(self) -> None:
        handler = self.handler(b"abcdefghij", {"Content-Length": "10"}, cap=3)
        self.assertEqual(handler._read_body(), b"abcdefghij")

    def test_content_length_body_truncation_is_rejected(self) -> None:
        handler = self.handler(b"abc", {"Content-Length": "10"}, cap=2)
        with self.assertRaises(ValueError) as caught:
            handler._read_body()
        self.assertIn("truncated", str(caught.exception))

    def test_chunked_body_survives_short_reads(self) -> None:
        wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        handler = self.handler(wire, {"Transfer-Encoding": "chunked"}, cap=2)
        self.assertEqual(handler._read_body(), b"hello world")

    def test_chunked_body_truncation_is_rejected(self) -> None:
        wire = b"5\r\nhel"
        handler = self.handler(wire, {"Transfer-Encoding": "chunked"}, cap=1)
        with self.assertRaises(ValueError) as caught:
            handler._read_body()
        self.assertIn("truncated", str(caught.exception))

    def test_chunked_body_requires_crlf_terminator(self) -> None:
        wire = b"5\r\nhelloXX0\r\n\r\n"
        handler = self.handler(wire, {"Transfer-Encoding": "chunked"}, cap=5)
        with self.assertRaises(ValueError) as caught:
            handler._read_body()
        self.assertIn("malformed chunk terminator", str(caught.exception))

    def test_chunked_body_rejects_missing_final_crlf(self) -> None:
        wire = b"5\r\nhello\r\n"
        handler = self.handler(wire, {"Transfer-Encoding": "chunked"}, cap=5)
        with self.assertRaises(ValueError) as caught:
            handler._read_body()
        self.assertIn("truncated", str(caught.exception))


class ClientWiringTests(unittest.TestCase):
    """The client provider entry is the only thing that makes the relay matter."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.file = Path(self.tmp.name) / "opencode.json"
        self.snapshot = Path(self.tmp.name) / "client_patch.json"
        self._saved = zen_relay.CLIENT_CONFIG_FILE, zen_relay.CLIENT_SNAPSHOT_FILE
        zen_relay.CLIENT_CONFIG_FILE = self.file
        zen_relay.CLIENT_SNAPSHOT_FILE = self.snapshot

    def tearDown(self) -> None:
        zen_relay.CLIENT_CONFIG_FILE, zen_relay.CLIENT_SNAPSHOT_FILE = self._saved
        self.tmp.cleanup()

    def read(self) -> dict:
        return json.loads(self.file.read_text(encoding="utf-8-sig"))

    def test_a_fresh_config_gets_a_provider_entry(self) -> None:
        zen_relay.wire_client("http://127.0.0.1:41988/v1")

        options = self.read()["provider"]["opencode"]["options"]
        self.assertEqual(options["baseURL"], "http://127.0.0.1:41988/v1")
        self.assertEqual(options["apiKey"], "public")

    def test_the_rest_of_the_config_is_kept(self) -> None:
        self.file.write_text(
            json.dumps(
                {
                    "model": "opencode/deepseek-v4.1-flash-free",
                    "mcp": {"rea": {"type": "local"}},
                    "provider": {"opencode": {"options": {"apiKey": "mine"}}},
                }
            ),
            encoding="utf-8",
        )

        zen_relay.wire_client()

        cfg = self.read()
        self.assertEqual(cfg["model"], "opencode/deepseek-v4.1-flash-free")
        self.assertIn("rea", cfg["mcp"])
        self.assertEqual(cfg["provider"]["opencode"]["options"]["apiKey"], "mine")

    def test_a_provider_package_is_dropped_so_the_catalogue_survives(self) -> None:
        self.file.write_text(
            json.dumps({"provider": {"opencode": {"npm": "@ai-sdk/openai-compatible"}}}),
            encoding="utf-8",
        )

        zen_relay.wire_client()

        self.assertNotIn("npm", self.read()["provider"]["opencode"])

    def test_the_written_file_has_no_byte_order_mark(self) -> None:
        self.file.write_bytes(
            b"\xef\xbb\xbf" + json.dumps({"model": "x"}).encode("utf-8")
        )

        zen_relay.wire_client()

        self.assertFalse(self.file.read_bytes()[:3] == b"\xef\xbb\xbf")
        self.assertEqual(self.read()["model"], "x")

    def test_a_broken_config_is_reported_not_overwritten(self) -> None:
        self.file.write_text("{not json", encoding="utf-8")

        result = zen_relay.wire_client()

        self.assertIn("not valid JSON", result)
        self.assertEqual(self.file.read_text(encoding="utf-8"), "{not json")

    # -- the way back ---------------------------------------------------

    def test_unwire_puts_the_original_provider_entry_back(self) -> None:
        original = {
            "model": "opencode/deepseek-v4.1-flash-free",
            "provider": {"opencode": {"options": {"baseURL": "https://api.example"}}},
        }
        self.file.write_text(json.dumps(original), encoding="utf-8")

        zen_relay.wire_client()
        self.assertEqual(
            self.read()["provider"]["opencode"]["options"]["baseURL"],
            "http://127.0.0.1:41988/v1",
        )
        zen_relay.unwire_client()

        self.assertEqual(self.read(), original)
        self.assertFalse(self.snapshot.is_file())

    def test_unwire_drops_the_provider_key_a_wire_created(self) -> None:
        self.file.write_text(json.dumps({"model": "x"}), encoding="utf-8")

        zen_relay.wire_client()
        zen_relay.unwire_client()

        self.assertEqual(self.read(), {"model": "x"})

    def test_unwire_leaves_an_unwired_config_alone(self) -> None:
        self.file.write_text(json.dumps({"model": "x"}), encoding="utf-8")
        before = self.file.read_text(encoding="utf-8")

        zen_relay.unwire_client()

        self.assertEqual(self.file.read_text(encoding="utf-8"), before)

    def test_unwire_without_a_snapshot_clears_a_stale_loopback_url(self) -> None:
        # An older build wrote the address and kept no copy of what was there,
        # which is exactly the case that used to force a manual config delete.
        self.file.write_text(
            json.dumps(
                {
                    "model": "x",
                    "provider": {
                        "opencode": {
                            "options": {
                                "baseURL": "http://127.0.0.1:41987/v1",
                                "apiKey": "public",
                            }
                        },
                        "caveman": {
                            "options": {"baseURL": "http://127.0.0.1:8787/w/opencode/v1"}
                        },
                    },
                }
            ),
            encoding="utf-8",
        )

        zen_relay.unwire_client()

        cfg = self.read()
        self.assertEqual(cfg["model"], "x")
        self.assertNotIn("opencode", cfg["provider"])
        self.assertEqual(
            cfg["provider"]["caveman"]["options"]["baseURL"],
            "http://127.0.0.1:8787/w/opencode/v1",
        )

    def test_a_second_wire_does_not_overwrite_the_snapshot(self) -> None:
        self.file.write_text(json.dumps({"provider": {"opencode": {}}}), encoding="utf-8")

        zen_relay.wire_client()
        zen_relay.wire_client()
        zen_relay.unwire_client()

        self.assertEqual(self.read(), {"provider": {"opencode": {}}})

    def test_config_and_snapshot_are_written_through_atomic_replace(self) -> None:
        self.file.write_text(json.dumps({"model": "x"}), encoding="utf-8")
        real_atomic = zen_relay.atomic_write_text
        calls: list[Path] = []

        def spy(path, text, encoding="utf-8"):
            calls.append(Path(path))
            real_atomic(path, text, encoding=encoding)

        with mock.patch.object(zen_relay, "atomic_write_text", side_effect=spy):
            result = zen_relay.wire_client()

        self.assertIn("opencode provider ->", result)
        self.assertEqual(calls, [self.snapshot, self.file])
        self.assertEqual(
            sorted(p.name for p in self.file.parent.iterdir()),
            ["client_patch.json", "opencode.json"],
        )

    def test_a_failed_config_replace_keeps_the_old_file_and_no_temp_files(self) -> None:
        original = json.dumps(
            {
                "model": "x",
                "provider": {"opencode": {"options": {"baseURL": "https://api.example"}}},
            }
        )
        self.file.write_text(original, encoding="utf-8")
        real_atomic = zen_relay.atomic_write_text

        def fail_on_config(path, text, encoding="utf-8"):
            if Path(path) == self.file:
                with mock.patch(
                    "ouc_common.os.replace", side_effect=OSError("disk full")
                ):
                    real_atomic(path, text, encoding=encoding)
                return
            real_atomic(path, text, encoding=encoding)

        with mock.patch.object(
            zen_relay, "atomic_write_text", side_effect=fail_on_config
        ):
            result = zen_relay.wire_client()

        self.assertIn("client config could not be written", result)
        self.assertEqual(self.file.read_text(encoding="utf-8"), original)
        self.assertEqual(
            sorted(p.name for p in self.file.parent.iterdir()),
            ["client_patch.json", "opencode.json"],
        )


class RelayCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.file = base / "opencode.json"
        self.snapshot = base / "client_patch.json"
        self._saved = zen_relay.CLIENT_CONFIG_FILE, zen_relay.CLIENT_SNAPSHOT_FILE
        zen_relay.CLIENT_CONFIG_FILE = self.file
        zen_relay.CLIENT_SNAPSHOT_FILE = self.snapshot

    def tearDown(self) -> None:
        zen_relay.CLIENT_CONFIG_FILE, zen_relay.CLIENT_SNAPSHOT_FILE = self._saved
        self.tmp.cleanup()

    def run_main(self, *args: str) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = zen_relay.main(list(args))
        return code, buf.getvalue().strip()

    def test_unwire_exits_nonzero_on_a_malformed_config(self) -> None:
        self.file.write_text("{not json", encoding="utf-8")

        code, out = self.run_main("--unwire")

        self.assertEqual(code, 1)
        self.assertIn("not valid JSON", out)
        self.assertEqual(self.file.read_text(encoding="utf-8"), "{not json")

    def test_unwire_exits_zero_when_nothing_was_wired(self) -> None:
        self.file.write_text(json.dumps({"model": "x"}), encoding="utf-8")

        code, out = self.run_main("--unwire")

        self.assertEqual(code, 0)
        self.assertIn("never wired", out)

    def test_unwire_exits_zero_and_restores_after_a_wire(self) -> None:
        self.file.write_text(json.dumps({"model": "x"}), encoding="utf-8")
        self.assertEqual(self.run_main("--wire")[0], 0)
        self.assertIn("provider", self.file.read_text(encoding="utf-8"))

        code, out = self.run_main("--unwire")

        self.assertEqual(code, 0)
        self.assertIn("restored", out)
        self.assertEqual(
            json.loads(self.file.read_text(encoding="utf-8")), {"model": "x"}
        )

    def test_unwire_error_messages_exit_nonzero(self) -> None:
        for marker in zen_relay._CLIENT_CONFIG_ERROR_MARKERS:
            with mock.patch.object(
                zen_relay, "unwire_client", return_value=f"{marker}: boom"
            ):
                code, out = self.run_main("--unwire")
            self.assertEqual(code, 1)
            self.assertIn("boom", out)

    def test_wire_exits_nonzero_on_a_malformed_config(self) -> None:
        self.file.write_text("{not json", encoding="utf-8")

        code, out = self.run_main("--wire")

        self.assertEqual(code, 1)
        self.assertIn("not valid JSON", out)


class GuardRelayWallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._saved = zen_relay.WALL_FILE
        zen_relay.WALL_FILE = self.dir / "relay_wall.json"
        zen_guard.RELAY_WALL_FILE = zen_relay.WALL_FILE
        self.state = {
            **zen_guard._default_state(),
            "relay_wall_seen": 0,
        }

    def tearDown(self) -> None:
        zen_relay.WALL_FILE = self._saved
        zen_guard.RELAY_WALL_FILE = self._saved
        self.tmp.cleanup()

    def write_wall(self, ts: int) -> None:
        zen_relay.WALL_FILE.write_text(
            json.dumps({"ts": ts, "status": 429}), encoding="utf-8"
        )

    def test_a_relay_wall_starts_a_rotation(self) -> None:
        now = int(time.time())
        self.write_wall(now)

        with mock.patch.object(zen_guard, "_save_state"):
            self.assertTrue(zen_guard._relay_wall_new(self.state))

        self.assertTrue(self.state["wall_pending"])
        self.assertEqual(self.state["wall_seen"], now)
        self.assertEqual(self.state["last_free_wall"], now)
        self.assertEqual(self.state["wall_generation"], 1)

    def test_the_same_wall_is_counted_once(self) -> None:
        now = int(time.time())
        self.write_wall(now)

        with mock.patch.object(zen_guard, "_save_state"):
            self.assertTrue(zen_guard._relay_wall_new(self.state))
        with mock.patch.object(zen_guard, "_save_state"):
            self.assertFalse(zen_guard._relay_wall_new(self.state))

    def test_a_missing_wall_file_is_not_a_wall(self) -> None:
        with mock.patch.object(zen_guard, "_save_state"):
            self.assertFalse(zen_guard._relay_wall_new(self.state))
