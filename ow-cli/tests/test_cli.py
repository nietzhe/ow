from __future__ import annotations

import contextlib
import io
import json
import tempfile
import tomllib
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from ow_cli import Inventory, main


class FakeRpcClient:
    def __init__(self, responses: dict[str, dict[str, Any]] | None = None):
        self.responses = responses or {}
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((method, params))
        return self.responses.get(method, {"updated": True})


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.inventory_path = Path(self.temporary_directory.name) / "devices.toml"

    def invoke(
        self,
        arguments: list[str],
        client: FakeRpcClient | None = None,
    ) -> tuple[int, str, str]:
        output = io.StringIO()
        errors = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
            patch("ow_cli.RpcClient", return_value=client or FakeRpcClient()),
        ):
            result = main(["--inventory", str(self.inventory_path), *arguments])
        return result, output.getvalue(), errors.getvalue()

    def seed_device(self, mac: str = "aa:bb:cc:dd:ee:01") -> None:
        inventory = Inventory(self.inventory_path)
        record = inventory.record(mac)
        record["name"] = "Desk"
        record["notes"] = "keep this"
        record["ipv4"] = "192.0.2.10"
        record["last_seen"] = datetime.now(UTC).isoformat()
        record["paused"] = False
        record["limits"] = None
        record["rules"] = []
        inventory.save()

    def test_scan_persists_and_merges_without_dropping_absent_records(self) -> None:
        self.seed_device()
        client = FakeRpcClient(
            {
                "discover": {
                    "devices": [
                        {
                            "device_id": "02:11:22:33:44:55",
                            "ipv4": "192.0.2.22",
                            "randomized_mac": True,
                        }
                    ]
                }
            }
        )

        result, output, errors = self.invoke(["scan"], client)

        self.assertEqual(result, 0)
        self.assertEqual(client.calls, [("discover", None)])
        self.assertIn("disable private Wi-Fi address rotation", errors)
        response = json.loads(output)
        by_mac = {device["device_id"]: device for device in response["devices"]}
        self.assertIn("aa:bb:cc:dd:ee:01", by_mac)
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:01"]["name"], "Desk")
        self.assertEqual(by_mac["02:11:22:33:44:55"]["ipv4"], "192.0.2.22")
        self.assertFalse(by_mac["02:11:22:33:44:55"]["stale"])

        with self.inventory_path.open("rb") as stream:
            persisted = tomllib.load(stream)["devices"]
        self.assertIn("aa:bb:cc:dd:ee:01", persisted)
        self.assertEqual(persisted["02:11:22:33:44:55"]["ipv4"], "192.0.2.22")
        self.assertEqual(persisted["aa:bb:cc:dd:ee:01"]["notes"], "keep this")

    def test_commands_map_to_documented_rpc_methods_and_params(self) -> None:
        self.seed_device()
        client = FakeRpcClient(
            {
                "discover": {"devices": []},
                "status": {"state": "idle", "enforcement_enabled": False},
            }
        )
        mac = "aa:bb:cc:dd:ee:01"

        commands = [
            ["scan"],
            ["limit", mac, "--upload-rate", "512kbit", "--download-rate", "1.5mbit"],
            ["limit", mac, "--clear"],
            ["rule", mac, "--rule-id", "block-quic", "--action", "block", "--protocol", "udp", "--port", "443", "--destination", "198.51.100.0/24"],
            ["rule", mac, "--rule-id", "block-quic", "--clear"],
            ["pause", mac],
            ["pause", mac, "--resume"],
            ["status"],
        ]
        for command in commands:
            result, _output, errors = self.invoke(command, client)
            self.assertEqual(result, 0, msg=f"{command}: {errors}")

        self.assertEqual(
            client.calls,
            [
                ("discover", None),
                (
                    "limit.set",
                    {
                        "device_id": mac,
                        "ipv4": "192.0.2.10",
                        "upload_rate": "512kbit",
                        "download_rate": "1.5mbit",
                    },
                ),
                ("limit.clear", {"device_id": mac, "ipv4": "192.0.2.10"}),
                (
                    "rule.set",
                    {
                        "device_id": mac,
                        "ipv4": "192.0.2.10",
                        "rule_id": "block-quic",
                        "action": "block",
                        "protocol": "udp",
                        "port": 443,
                        "destination": "198.51.100.0/24",
                    },
                ),
                (
                    "rule.clear",
                    {"device_id": mac, "ipv4": "192.0.2.10", "rule_id": "block-quic"},
                ),
                ("pause", {"device_id": mac, "ipv4": "192.0.2.10"}),
                ("resume", {"device_id": mac, "ipv4": "192.0.2.10"}),
                ("status", None),
            ],
        )

        with self.inventory_path.open("rb") as stream:
            record = tomllib.load(stream)["devices"][mac]
        self.assertIsNone(record.get("limits"))
        self.assertEqual(record["rules"], [])
        self.assertFalse(record["paused"])

    def test_name_and_devices_are_inventory_only(self) -> None:
        client = FakeRpcClient()
        result, _output, errors = self.invoke(
            ["name", "AA:BB:CC:DD:EE:01", "Living room", "--notes", "TV"], client
        )
        self.assertEqual(result, 0, errors)
        result, output, errors = self.invoke(["devices"], client)
        self.assertEqual(result, 0, errors)
        self.assertEqual(client.calls, [])
        device = json.loads(output)["devices"][0]
        self.assertEqual(device["device_id"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(device["name"], "Living room")
        self.assertEqual(device["notes"], "TV")

    def test_status_refreshes_inventory_from_core_reconciliation(self) -> None:
        self.seed_device()
        mac = "aa:bb:cc:dd:ee:01"
        last_seen = int(datetime.now(UTC).timestamp())
        client = FakeRpcClient(
            {
                "status": {
                    "state": "active",
                    "devices": [
                        {
                            "device_id": mac,
                            "observed_ipv4": "192.0.2.20",
                            "last_seen_unix": last_seen,
                            "stale": False,
                        }
                    ],
                }
            }
        )

        result, output, errors = self.invoke(["status"], client)

        self.assertEqual(result, 0, errors)
        self.assertEqual(json.loads(output)["stale_devices"], [])
        with self.inventory_path.open("rb") as stream:
            record = tomllib.load(stream)["devices"][mac]
        self.assertEqual(record["ipv4"], "192.0.2.20")
        self.assertEqual(record["last_seen"], datetime.fromtimestamp(last_seen, UTC).isoformat(timespec="seconds").replace("+00:00", "Z"))

    def test_rejects_non_unicast_and_zero_mac_addresses(self) -> None:
        client = FakeRpcClient()
        for mac in ("00:00:00:00:00:00", "01:00:5e:00:00:01"):
            result, _output, errors = self.invoke(["name", mac, "Invalid"], client)
            self.assertEqual(result, 1)
            self.assertIn("unicast and non-zero", errors)
        self.assertEqual(client.calls, [])

    def test_status_reports_inventory_records_stale_after_five_minutes(self) -> None:
        inventory = Inventory(self.inventory_path)
        old_record = inventory.record("aa:bb:cc:dd:ee:01")
        old_record["name"] = "Offline"
        old_record["ipv4"] = "192.0.2.10"
        old_record["last_seen"] = (
            datetime.now(UTC) - timedelta(minutes=6)
        ).isoformat()
        inventory.save()
        client = FakeRpcClient({"status": {"state": "idle"}})

        result, output, errors = self.invoke(["status"], client)

        self.assertEqual(result, 0, errors)
        self.assertEqual(client.calls, [("status", None)])
        response = json.loads(output)
        self.assertEqual(response["stale_devices"][0]["device_id"], "aa:bb:cc:dd:ee:01")
        self.assertTrue(response["stale_devices"][0]["stale"])

    def test_ping_keeps_socket_override_and_rpc_method(self) -> None:
        client = FakeRpcClient({"ping": {"ok": True, "service": "ow-core"}})
        result, output, errors = self.invoke(["ping", "--socket", "/tmp/test.sock"], client)
        self.assertEqual(result, 0, errors)
        self.assertEqual(output.strip(), "ow-core: ok")
        self.assertEqual(client.calls, [("ping", None)])


if __name__ == "__main__":
    unittest.main()
