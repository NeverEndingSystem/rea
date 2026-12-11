"""Owner commands must proceed while unauthenticated loopback peers stall reads.

The Cutter bridge accepts on one thread and reads an authentication frame
before it checks the session token. These tests are the availability contract:
an authenticated owner command still completes within a fraction of a second
while other loopback sockets withhold a newline, including a structurally
valid hello that never supplies a proof. They fail while that accept thread
waits out each unauthenticated frame before calling accept again.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
import uuid
from pathlib import Path


def _install_host_stubs() -> None:
    cutter = types.ModuleType("cutter")
    cutter.CutterPlugin = type("CutterPlugin", (), {})
    sys.modules["cutter"] = cutter
    qtcore = types.ModuleType("PySide6.QtCore")
    qtcore.QObject = type("QObject", (), {})
    qtcore.Signal = lambda *_args: object()
    pyside = types.ModuleType("PySide6")
    pyside.QtCore = qtcore
    sys.modules["PySide6"] = pyside
    sys.modules["PySide6.QtCore"] = qtcore


_install_host_stubs()
MODULE_PATH = Path(__file__).parents[2] / "bridge" / "cutter" / "rea_bridge.py"
spec = importlib.util.spec_from_file_location(
    "rea_cutter_bridge_unauthenticated_accept", MODULE_PATH
)
bridge = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = bridge
assert spec.loader is not None
spec.loader.exec_module(bridge)

# Below one authentication-frame deadline, and below a backlog of peers that
# each consume that deadline on the only accept thread.
OWNER_BUDGET_SECONDS = 0.3
HELD_PEER_COUNT = 8


class _FastDispatcher:
    generation = 1
    current_file = "/tmp/sample.bin"
    cutter_version = "test"

    def __init__(self) -> None:
        self.dispatch = self
        self.completed_commands: dict[str, str] = {}

    def can_accept_command(self) -> bool:
        return len(self.completed_commands) < bridge.MAX_COMPLETION_RECEIPTS

    def _read_current_file(self) -> str:
        return self.current_file

    def emit(self, request: dict, reply: dict) -> None:
        kind = request.get("kind")
        if kind == "status":
            reply.update(
                {
                    "ok": True,
                    "session_id": request["session_id"],
                    "document_generation": self.generation,
                    "current_file": self.current_file,
                    "cutter_version": self.cutter_version,
                    "identity_status": "partial",
                    "completed_commands": [],
                }
            )
        else:
            reply.update({"ok": True, "execution_state": "complete"})
            request_id = request.get("request_id")
            if kind == "command" and isinstance(request_id, str):
                self.completed_commands[request_id] = "complete"
        request["_event"].set()


class UnauthenticatedAcceptAvailabilityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        os.chmod(self.temp.name, 0o700)
        self._previous_directory = os.environ.get("REA_CUTTER_BRIDGE_DIR")
        os.environ["REA_CUTTER_BRIDGE_DIR"] = self.temp.name
        self.dispatcher = _FastDispatcher()
        self.server = bridge._BridgeServer(self.dispatcher)
        self.server.start()
        deadline = time.monotonic() + 3
        while not self.server.descriptor.exists() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(self.server.descriptor.exists())
        self.held: list[socket.socket] = []

    def tearDown(self) -> None:
        self._close_held()
        self.server.stop()
        self.server.join(timeout=3)
        if self._previous_directory is None:
            os.environ.pop("REA_CUTTER_BRIDGE_DIR", None)
        else:
            os.environ["REA_CUTTER_BRIDGE_DIR"] = self._previous_directory
        self.temp.cleanup()

    def _close_held(self) -> None:
        while self.held:
            peer = self.held.pop()
            try:
                peer.close()
            except OSError:
                pass

    def _connect(self) -> socket.socket:
        peer = socket.create_connection(
            ("127.0.0.1", self.server.port), timeout=2
        )
        self.held.append(peer)
        return peer

    def _hold_peers(self, payload: bytes) -> None:
        for _ in range(HELD_PEER_COUNT):
            peer = self._connect()
            if payload:
                peer.sendall(payload)
        # Let the accept thread enter the frame reader for the first peer.
        time.sleep(0.05)
        self.assertGreaterEqual(len(self.held), HELD_PEER_COUNT)

    def _owner_exchange(self, request: dict) -> tuple[dict, float]:
        token = self.server.token.encode()
        client_nonce = os.urandom(32).hex()
        started = time.monotonic()
        connection = socket.create_connection(
            ("127.0.0.1", self.server.port), timeout=OWNER_BUDGET_SECONDS
        )
        try:
            connection.settimeout(OWNER_BUDGET_SECONDS)
            self._send(
                connection, {"kind": "rea-auth-v2", "nonce": client_nonce}
            )
            challenge = self._read_frame(connection)
            server_nonce = challenge["nonce"]
            expected_server = hmac.new(
                token,
                f"rea-cutter-server-v2:{self.server.session_id}:{client_nonce}:{server_nonce}".encode(),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(challenge["proof"], expected_server):
                raise AssertionError("owner challenge proof did not match")
            request_bytes = json.dumps(request, separators=(",", ":"))
            proof = hmac.new(
                token,
                f"rea-cutter-client-v2:{self.server.session_id}:{client_nonce}:{server_nonce}:{request_bytes}".encode(),
                hashlib.sha256,
            ).hexdigest()
            self._send(connection, {"request": request_bytes, "proof": proof})
            frame = self._read_frame(connection)
            response_text = frame["response"]
            expected_response = hmac.new(
                token,
                f"rea-cutter-response-v2:{self.server.session_id}:{client_nonce}:{server_nonce}:{response_text}".encode(),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(frame["proof"], expected_response):
                raise AssertionError("owner response proof did not match")
            response = json.loads(response_text)
            return response, time.monotonic() - started
        finally:
            connection.close()

    @staticmethod
    def _send(connection: socket.socket, value: dict) -> None:
        connection.sendall(
            json.dumps(value, separators=(",", ":")).encode() + b"\n"
        )

    @staticmethod
    def _read_frame(connection: socket.socket) -> dict:
        data = bytearray()
        while b"\n" not in data:
            part = connection.recv(4096)
            if not part:
                raise AssertionError("owner connection closed before a frame")
            data.extend(part)
            if len(data) > bridge.MAX_FRAME_BYTES:
                raise AssertionError("owner frame exceeded the bridge limit")
        line, remainder = bytes(data).split(b"\n", 1)
        if remainder:
            raise AssertionError("unexpected pipelined owner frame")
        parsed = json.loads(line)
        if not isinstance(parsed, dict):
            raise AssertionError("owner frame was not an object")
        return parsed

    def _assert_owner_command_completes(self, kind: str) -> None:
        request_id = f"owner-{uuid.uuid4()}"
        try:
            response, elapsed = self._owner_exchange(
                {
                    "kind": kind,
                    "session_id": self.server.session_id,
                    "request_id": request_id,
                }
            )
        except (TimeoutError, OSError, AssertionError) as error:
            self.fail(
                "authenticated owner command did not finish while "
                f"unauthenticated loopback peers occupied the bridge: {error}"
            )
        self.assertLess(elapsed, OWNER_BUDGET_SECONDS)
        self.assertIs(response.get("ok"), True)

    def test_partial_unauthenticated_frames_cannot_delay_owner_command(self) -> None:
        # No newline, so the frame reader blocks before any token check.
        # One peer sends nothing; the rest send a prefix of an auth hello.
        self._connect()
        for _ in range(HELD_PEER_COUNT - 1):
            peer = self._connect()
            peer.sendall(b'{"kind":"rea-auth-v2"')
        time.sleep(0.05)
        self._assert_owner_command_completes("command")

    def test_tokenless_hello_without_proof_cannot_delay_owner_command(self) -> None:
        # A 64-character nonce satisfies the structural hello check and does
        # not require the session token. Withholding the proof frame blocks
        # the second read on the same accept thread.
        hello = (
            json.dumps(
                {"kind": "rea-auth-v2", "nonce": "n" * 64},
                separators=(",", ":"),
            ).encode()
            + b"\n"
        )
        self._hold_peers(hello)
        self._assert_owner_command_completes("status")

    def test_repeated_partial_connections_cannot_deny_owner_command(self) -> None:
        self._hold_peers(b"{")
        stop = threading.Event()
        lock = threading.Lock()

        def refill() -> None:
            while not stop.is_set():
                try:
                    peer = socket.create_connection(
                        ("127.0.0.1", self.server.port), timeout=0.05
                    )
                except OSError:
                    continue
                try:
                    peer.sendall(b"{")
                except OSError:
                    peer.close()
                    continue
                with lock:
                    self.held.append(peer)

        thread = threading.Thread(target=refill, daemon=True)
        thread.start()
        try:
            self._assert_owner_command_completes("command")
        finally:
            stop.set()
            thread.join(timeout=1)


if __name__ == "__main__":
    unittest.main()
