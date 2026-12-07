from __future__ import annotations

import json
import os
import re
import socket
import tempfile
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = 1
DEFAULT_SOCKET = "/run/ow/control.sock"
DEFAULT_INVENTORY = "~/.config/ow/devices.toml"
MAX_RESPONSE_BYTES = 1_048_576
STALE_AFTER = timedelta(minutes=5)
_MAC_PATTERN = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")


class RpcError(RuntimeError):
    def __init__(self, code: int, message: str):
        self.code = code
        self.message = message
        super().__init__(f"RPC error {code}: {message}")


class RpcClient:
    def __init__(self, socket_path: str = DEFAULT_SOCKET, timeout: float = 30.0):
        self.socket_path = socket_path
        self.timeout = timeout
        self._next_id = 1

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        request_id = self._next_id
        self._next_id += 1
        request: dict[str, Any] = {
            "jsonrpc": "2.0",
            "ow_version": PROTOCOL_VERSION,
            "method": method,
            "id": request_id,
        }

        if params is not None:
            request["params"] = params
        payload = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self.timeout)
            connection.connect(self.socket_path)
            connection.sendall(payload)
            with connection.makefile("rb") as stream:
                response_line = stream.readline(MAX_RESPONSE_BYTES + 1)

        if not response_line:
            raise RuntimeError("ow-core closed the socket without a response")
        
        if len(response_line) > MAX_RESPONSE_BYTES or not response_line.endswith(b"\n"):
            raise RuntimeError("ow-core response is too large or not newline-terminated")
        try:
            response = json.loads(response_line)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError("ow-core returned malformed JSON") from error

        if not isinstance(response, dict):
            raise TypeError("ow-core returned a non-object response")
        if (
            response.get("jsonrpc") != "2.0"
            or type(response.get("ow_version")) is not int
            or response.get("ow_version") != PROTOCOL_VERSION
            or type(response.get("id")) is not int
            or response.get("id") != request_id
        ):
            raise RuntimeError("ow-core response does not match the request")

        if "error" in response and set(response) == {
            "jsonrpc",
            "ow_version",
            "id",
            "error",
        }:
            error = response["error"]
            if (
                isinstance(error, dict)
                and set(error) == {"code", "message"}
                and isinstance(error["code"], int)
                and not isinstance(error["code"], bool)
                and isinstance(error["message"], str)
            ):
                raise RpcError(error["code"], error["message"])
            raise RuntimeError("ow-core returned an invalid error object")

        if set(response) != {"jsonrpc", "ow_version", "id", "result"}:
            raise RuntimeError("ow-core returned an invalid response schema")
        if not isinstance(response["result"], dict):
            raise TypeError("ow-core returned a non-object result")
        return response["result"]

    def ping(self) -> dict[str, Any]:
        return self.call("ping")

    def status(self) -> dict[str, Any]:
        return self.call("status")


def canonical_mac(value: str) -> str:
    if not _MAC_PATTERN.fullmatch(value):
        raise ValueError(f"invalid MAC address: {value}")
    octets = bytes(int(part, 16) for part in value.split(":"))
    if octets[0] & 1 or not any(octets):
        raise ValueError("MAC address must be unicast and non-zero")
    return value.lower()


def is_randomized_mac(mac: str) -> bool:
    return bool(int(mac[:2], 16) & 0x02)


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_value(value: Any) -> str:
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        fields = ", ".join(
            f"{key} = {_toml_value(item)}" for key, item in value.items()
        )
        return "{ " + fields + " }"
    raise TypeError(f"unsupported inventory value: {type(value).__name__}")


class Inventory:
    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        self.records: dict[str, dict[str, Any]] = {}
        if self.path.exists():
            try:
                with self.path.open("rb") as stream:
                    parsed = tomllib.load(stream)
            except (OSError, tomllib.TOMLDecodeError) as error:
                raise ValueError(f"could not read inventory {self.path}: {error}") from error
            devices = parsed.get("devices", {})
        
            if not isinstance(devices, dict):
                raise ValueError("inventory must contain a [devices] table")
        
            for key, value in devices.items():
                if not isinstance(key, str) or not isinstance(value, dict):
                    raise TypeError("inventory devices must be tables keyed by MAC address")
                
                mac = canonical_mac(key)
                if mac in self.records:
                    raise ValueError(f"duplicate canonical MAC in inventory: {mac}")
                
                record = dict(value)
                record.setdefault("name", "")
                record.setdefault("notes", "")
                record.setdefault("ipv4", None)
                record.setdefault("last_seen", None)
                record.setdefault("paused", False)
                record.setdefault("limits", None)
                record.setdefault("rules", [])
                
                if not isinstance(record["rules"], list):
                    raise TypeError(f"inventory rules for {mac} must be an array")
                
                if any(not isinstance(rule, dict) for rule in record["rules"]):
                    raise TypeError(f"inventory rules for {mac} must contain tables")
                
                self.records[mac] = record

    def record(self, mac: str) -> dict[str, Any]:
        canonical = canonical_mac(mac)
        return self.records.setdefault(
            canonical,
            {
                "name": "",
                "notes": "",
                "ipv4": None,
                "last_seen": None,
                "paused": False,
                "limits": None,
                "rules": [],
            },
        )

    def save(self) -> None:
        lines = ["[devices]"]
        for mac, record in sorted(self.records.items()):
            lines.extend(("", f"[devices.{_toml_string(mac)}]"))
            for field in ("name", "notes", "ipv4", "last_seen", "paused", "limits", "rules"):
                value = record.get(field)
                
                if field in ("ipv4", "last_seen", "limits") and value is None:
                    continue
                lines.append(f"{field} = {_toml_value(value)}")
        
        content = "\n".join(lines) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.path.parent, delete=False
            ) as stream:
                temporary_path = stream.name
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary_path, 0o600)
            os.replace(temporary_path, self.path)
        finally:
            if temporary_path and os.path.exists(temporary_path):
                os.unlink(temporary_path)

    def devices(self, now: datetime | None = None) -> list[dict[str, Any]]:
        current_time = now or datetime.now(UTC)
        result = []
        for mac, record in sorted(self.records.items()):
            item = {"device_id": mac, **record}
            item["stale"] = self.is_stale(record, current_time)
            result.append(item)
        return result

    @staticmethod
    def is_stale(record: dict[str, Any], now: datetime) -> bool:
        last_seen = record.get("last_seen")
        if not isinstance(last_seen, str):
            return True
        try:
            timestamp = datetime.fromisoformat(last_seen)
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=UTC)
        except ValueError:
            return True
        return now - timestamp > STALE_AFTER


def _seen_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sync_inventory_from_status(inventory: Inventory, status: dict[str, Any]) -> None:
    devices = status.get("devices")
    if not isinstance(devices, list):
        return
    changed = False
    for device in devices:
        if not isinstance(device, dict) or not isinstance(device.get("device_id"), str):
            continue
        try:
            mac = canonical_mac(device["device_id"])
        except ValueError:
            continue
        
        record = inventory.records.get(mac)
        if record is None:
            continue
        
        observed_ipv4 = device.get("observed_ipv4")
        if isinstance(observed_ipv4, str) and record.get("ipv4") != observed_ipv4:
            record["ipv4"] = observed_ipv4
            changed = True
        
        last_seen = device.get("last_seen_unix")
        if type(last_seen) is int and last_seen >= 0:
            timestamp = (
                datetime.fromtimestamp(last_seen, UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
            )
        
            if record.get("last_seen") != timestamp:
                record["last_seen"] = timestamp
                changed = True
    if changed:
        inventory.save()


def _policy_target(inventory: Inventory, mac_value: str) -> tuple[str, dict[str, Any]]:
    mac = canonical_mac(mac_value)
    record = inventory.record(mac)
    ipv4 = record.get("ipv4")
    if not isinstance(ipv4, str) or not ipv4:
        raise ValueError(f"no IPv4 address is known for {mac}; run 'ow scan' first")
    return mac, record


def _add_mac_argument(parser: Any) -> None:
    parser.add_argument("mac", help="device MAC address")


def _make_parser() -> Any:
    import argparse

    parser = argparse.ArgumentParser(prog="ow", description="Control the local ow-core daemon")
    parser.add_argument("--socket", default=DEFAULT_SOCKET, help="control socket path")
    parser.add_argument("--timeout", type=float, default=30.0, help="RPC timeout in seconds")
    parser.add_argument(
        "--inventory",
        default=DEFAULT_INVENTORY,
        help="device inventory TOML path (default: ~/.config/ow/devices.toml)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    def add_command(name: str, help_text: str) -> Any:
        command_parser = commands.add_parser(name, help=help_text)
        command_parser.add_argument("--socket", default=argparse.SUPPRESS, help="control socket path")
        command_parser.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="RPC timeout in seconds")
        command_parser.add_argument("--inventory", default=argparse.SUPPRESS, help="device inventory TOML path")
        return command_parser

    add_command("ping", "check the ow-core connection")
    add_command("status", "show daemon status and stale inventory devices")
    add_command("devices", "list devices in the local inventory")
    add_command("scan", "discover devices and refresh the local inventory")

    name = add_command("name", "set a device's friendly name and notes")
    _add_mac_argument(name)
    name.add_argument("friendly_name")
    name.add_argument("--notes", help="replace the device notes")

    limit = add_command("limit", "set or clear device bandwidth limits")
    _add_mac_argument(limit)
    limit.add_argument("--upload-rate", "--upload", dest="upload_rate")
    limit.add_argument("--download-rate", "--download", dest="download_rate")
    limit.add_argument("--clear", action="store_true", help="clear configured limits")

    rule = add_command("rule", "set or clear a device traffic rule")
    _add_mac_argument(rule)
    rule.add_argument("--rule-id", required=True)
    rule.add_argument("--clear", action="store_true", help="remove this rule")
    rule.add_argument("--action", choices=("allow", "block"))
    rule.add_argument("--protocol", choices=("tcp", "udp", "icmp"))
    rule.add_argument("--port", type=int)
    rule.add_argument("--destination")

    pause = add_command("pause", "pause or resume a device")
    _add_mac_argument(pause)
    pause.add_argument("--resume", action="store_true", help="resume instead of pause")
    return parser


def _render(result: Any) -> None:
    print(json.dumps(result, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    import sys

    arguments = _make_parser().parse_args(argv)
    try:
        if arguments.command == "ping":
            result = RpcClient(arguments.socket, arguments.timeout).call("ping")
            print(
                f"{result.get('service', 'ow-core')}: "
                f"{'ok' if result.get('ok') is True else 'unexpected response'}"
            )
            return 0

        inventory = Inventory(arguments.inventory)
        if arguments.command == "devices":
            _render({"devices": inventory.devices()})
            return 0

        if arguments.command == "name":
            mac = canonical_mac(arguments.mac)
            record = inventory.record(mac)
            record["name"] = arguments.friendly_name
            if arguments.notes is not None:
                record["notes"] = arguments.notes
            inventory.save()
            _render({"device_id": mac, **record})
            return 0

        client = RpcClient(arguments.socket, arguments.timeout)
        if arguments.command == "scan":
            result = client.call("discover")
            discovered = result.get("devices")
            if not isinstance(discovered, list):
                raise RuntimeError("discover response does not contain a devices array")
            
            for device in discovered:
                if not isinstance(device, dict):
                    raise TypeError("discover response contains an invalid device")
            
                raw_mac = device.get("device_id", device.get("mac"))
                if not isinstance(raw_mac, str):
                    raise TypeError("discover response contains a device without a MAC")
                mac = canonical_mac(raw_mac)
            
                ipv4 = device.get("ipv4")
                if not isinstance(ipv4, str) or not ipv4:
                    raise RuntimeError(f"discover response contains no IPv4 address for {mac}")
            
                record = inventory.record(mac)
                record["ipv4"] = ipv4
                record["last_seen"] = _seen_now()
                if device.get("randomized_mac") is True or is_randomized_mac(mac):
                    print(
                        f"ow: warning: {mac} appears to use a locally administered/randomized MAC; "
                        "disable private Wi-Fi address rotation for stable device tracking.",
                        file=sys.stderr,
                    )
            
            inventory.save()
            _render({"discovered": discovered, "devices": inventory.devices()})
            return 0

        if arguments.command == "status":
            result = client.call("status")
            _sync_inventory_from_status(inventory, result)
            
            core_stale = {
                canonical_mac(device["device_id"])
                for device in result.get("devices", [])
                if isinstance(device, dict)
                and isinstance(device.get("device_id"), str)
                and device.get("stale") is True
            }
            
            stale_devices = []
            for device in inventory.devices():
                if device["stale"] or device["device_id"] in core_stale:
                    device["stale"] = True
                    stale_devices.append(device)
            result["stale_devices"] = stale_devices
            _render(result)
            return 0

        if arguments.command == "limit":
            mac, record = _policy_target(inventory, arguments.mac)
            if arguments.clear:
                if arguments.upload_rate is not None or arguments.download_rate is not None:
                    raise ValueError("--clear cannot be combined with bandwidth rates")
            
                method = "limit.clear"
                params = {"device_id": mac, "ipv4": record["ipv4"]}
                desired_limits = None
            else:
                if not arguments.upload_rate or not arguments.download_rate:
                    raise ValueError("limit requires both --upload-rate and --download-rate")
            
                method = "limit.set"
                desired_limits = {
                    "upload_rate": arguments.upload_rate,
                    "download_rate": arguments.download_rate,
                }
                params = {"device_id": mac, "ipv4": record["ipv4"], **desired_limits}
            
            result = client.call(method, params)
            record["limits"] = desired_limits
            inventory.save()
            
            _render(result)
            return 0

        if arguments.command == "rule":
            mac, record = _policy_target(inventory, arguments.mac)
            if arguments.clear:
                if any(
                    value is not None
                    for value in (arguments.action, arguments.protocol, arguments.port, arguments.destination)
                ):
                    raise ValueError("--clear cannot be combined with rule settings")
                method = "rule.clear"
                params = {"device_id": mac, "ipv4": record["ipv4"], "rule_id": arguments.rule_id}
            else:
                if arguments.action is None or arguments.protocol is None:
                    raise ValueError("rule requires --action and --protocol")
                method = "rule.set"
                params = {
                    "device_id": mac,
                    "ipv4": record["ipv4"],
                    "rule_id": arguments.rule_id,
                    "action": arguments.action,
                    "protocol": arguments.protocol,
                }
                if arguments.port is not None:
                    params["port"] = arguments.port
                if arguments.destination is not None:
                    params["destination"] = arguments.destination
            
            result = client.call(method, params)
            rules = record["rules"]
            
            if method == "rule.clear":
                record["rules"] = [rule for rule in rules if rule.get("rule_id") != arguments.rule_id]
            else:
                record["rules"] = [rule for rule in rules if rule.get("rule_id") != arguments.rule_id]
                record["rules"].append({key: value for key, value in params.items() if key not in ("device_id", "ipv4")})
            inventory.save()
            _render(result)
            return 0

        if arguments.command == "pause":
            mac, record = _policy_target(inventory, arguments.mac)
            method = "resume" if arguments.resume else "pause"
            result = client.call(method, {"device_id": mac, "ipv4": record["ipv4"]})
            record["paused"] = not arguments.resume
            
            inventory.save()
            _render(result)
            return 0

        raise ValueError(f"unsupported command: {arguments.command}")
    except (OSError, RuntimeError, TypeError, ValueError, KeyError) as error:
        print(f"ow: {error}", file=sys.stderr)
        return 1
