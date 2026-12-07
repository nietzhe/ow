from __future__ import annotations

import json
import socket
import tempfile
import unittest
from collections.abc import Callable
from io import BytesIO
from pathlib import Path
from typing import Any, Self
from unittest.mock import patch

from ow_cli import PROTOCOL_VERSION, RpcClient, RpcError


class FakeConnection:
    def __init__(
        self,
        response_factory: Callable[[dict[str, Any]], dict[str, Any]],
        received: list[dict[str, Any]],
    ) -> None:
        self.response_factory = response_factory
        self.received = received
        self.response = b""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def settimeout(self, _timeout: float) -> None:
        pass

    def connect(self, _socket_path: str) -> None:
        pass

    def sendall(self, payload: bytes) -> None:
        request = json.loads(payload)
        self.received.append(request)
        self.response = json.dumps(self.response_factory(request)).encode() + b"\n"

    def makefile(self, _mode: str) -> BytesIO:
        return BytesIO(self.response)


class RpcClientTests(unittest.TestCase):
    def rpc(
        self, response_factory: Callable[[dict[str, Any]], dict[str, Any]]
    ) -> tuple[RpcClient, list[dict[str, Any]], list[tuple[int, int]]]:
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        socket_path = str(Path(temporary_directory.name) / "control.sock")
        received: list[dict[str, Any]] = []
        socket_calls: list[tuple[int, int]] = []

        def create_connection(family: int, kind: int) -> FakeConnection:
            socket_calls.append((family, kind))
            return FakeConnection(response_factory, received)

        socket_patch = patch("ow_cli.socket.socket", side_effect=create_connection)
        socket_patch.start()
        self.addCleanup(socket_patch.stop)
        return RpcClient(socket_path), received, socket_calls

    def test_ping_request_and_result(self) -> None:
        client, received, socket_calls = self.rpc(
            lambda request: {
                "jsonrpc": "2.0",
                "ow_version": PROTOCOL_VERSION,
                "id": request["id"],
                "result": {"ok": True, "service": "ow-core"},
            }
        )

        self.assertEqual(client.ping(), {"ok": True, "service": "ow-core"})
        self.assertEqual(received[0]["method"], "ping")
        self.assertEqual(received[0]["ow_version"], 1)
        self.assertNotIn("params", received[0])
        self.assertEqual(socket_calls, [(socket.AF_UNIX, socket.SOCK_STREAM)])

    def test_params_are_included_only_when_provided(self) -> None:
        client, received, _ = self.rpc(
            lambda request: {
                "jsonrpc": "2.0",
                "ow_version": PROTOCOL_VERSION,
                "id": request["id"],
                "result": {"updated": True},
            }
        )
        params = {"device_id": "aa:bb:cc:dd:ee:01", "ipv4": "192.0.2.10"}

        self.assertEqual(client.call("pause", params), {"updated": True})
        self.assertEqual(received[0]["method"], "pause")
        self.assertEqual(received[0]["params"], params)

    def test_status_and_rpc_error(self) -> None:
        status, _, _ = self.rpc(
            lambda request: {
                "jsonrpc": "2.0",
                "ow_version": PROTOCOL_VERSION,
                "id": request["id"],
                "result": {"state": "idle", "enforcement_enabled": False},
            }
        )
        self.assertEqual(status.status()["state"], "idle")

        error, _, _ = self.rpc(
            lambda request: {
                "jsonrpc": "2.0",
                "ow_version": PROTOCOL_VERSION,
                "id": request["id"],
                "error": {"code": -32601, "message": "method not found"},
            }
        )
        with self.assertRaises(RpcError) as raised:
            error.ping()
        self.assertEqual(raised.exception.code, -32601)

    def test_rejects_mismatched_id_and_unknown_response_fields(self) -> None:
        mismatched, _, _ = self.rpc(
            lambda _request: {
                "jsonrpc": "2.0",
                "ow_version": PROTOCOL_VERSION,
                "id": 99,
                "result": {},
            }
        )
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            mismatched.ping()

        extra, _, _ = self.rpc(
            lambda request: {
                "jsonrpc": "2.0",
                "ow_version": PROTOCOL_VERSION,
                "id": request["id"],
                "result": {},
                "extra": True,
            }
        )
        with self.assertRaisesRegex(RuntimeError, "schema"):
            extra.ping()


if __name__ == "__main__":
    unittest.main()
