# ow (OverWire)

**Regulate. Restrict. Protect.**

`ow` is a local LAN pacing project. It includes MAC-based DHCP reconciliation, stale-device and IPv6-bypass status, the unprivileged CLI, and a systemd deployment. Enforcement remains IPv4-only; it does not redirect or block IPv6.

## Purpose

provides access control (firewall rules) and bandwidth management so that families can set limits on, and keep a healthy balance between, real-world and online interaction. A parent can pace, restrict, or pause the devices they own and manage, so that time online does not crowd out time together offline.

it is built for a home network and the devices you own, and it is meant to be transparent: enforcement is visible in `status`, never hidden. It works only at the IP, port, and protocol level, with no payload inspection, DNS spoofing, or traffic sniffing, and it keeps aggregate counters only.

## Layout

```text
ow-core/     Rust daemon and module skeleton
ow-cli/      Python package and tests
deploy/      systemd unit, sysusers/tmpfiles config, example daemon config
tests/       future isolated network-namespace tests
docs/        IPC contract and deployment runbook
```

## Configure and run (development)

1. Install nftables, iproute2, and dbus; enforcement requires CAP_NET_ADMIN and CAP_NET_RAW. Do not test against a LAN you do not administer.
2. Copy `deploy/core.example.toml` to a readable config and replace example UID/GID values with your numeric IDs. For any device enforcement, set `lan_interface` to your wired LAN interface. For development, set `socket_path` and `state_path` to files under `/tmp`.
3. Ensure the socket and state parent directories exist and are writable by the daemon account.
4. Start the daemon and client in separate terminals:

```sh
cargo run -p ow-core -- --config /path/to/core.toml
# add --allow-wireless only when intentionally testing over Wi-Fi.
uv run --project ow-cli ow --socket /path/to/control.sock ping
uv run --project ow-cli ow --socket /path/to/control.sock status
```

The daemon creates the socket with mode `0660`; its group is the daemon process's primary group. Set `lan_interface` to a wired NIC before applying policy. The daemon redirects only policy-selected devices, refreshes ARP replies each second, reconciles MAC-to-IPv4 mappings every 10 seconds, and restores saved ARP/sysctl/tc/nft state on clean shutdown or `--restore-all`. Suspend hooks use the system D-Bus PrepareForSleep signal. Only default noqueue / fq_codel roots without existing tc classes or filters are supported. For the systemd production setup, see [`docs/deployment.md`](docs/deployment.md).

The CLI stores friendly names, notes, last-seen data, and desired policies in `~/.config/ow/devices.toml` (mode 0600). Example commands:

```sh
uv run --project ow-cli ow scan
uv run --project ow-cli ow devices
uv run --project ow-cli ow name aa:bb:cc:dd:ee:01 "Tablet" --notes "Living room"
uv run --project ow-cli ow limit aa:bb:cc:dd:ee:01 --upload-rate 512kbit --download-rate 1.5mbit
uv run --project ow-cli ow rule aa:bb:cc:dd:ee:01 --rule-id block-quic --action block --protocol udp --port 443
uv run --project ow-cli ow pause aa:bb:cc:dd:ee:01
uv run --project ow-cli ow status
```

Run `ow pause MAC --resume` to resume a device, and `ow limit MAC --clear` / `ow rule MAC --rule-id ID --clear` to remove policy. Devices are stale after five minutes without a successful scan. Randomized/local MACs are warned about during scan, turn off private-address rotation for this network if stable enforcement is intended.

## Recovery limits

Redirect announcements are refreshed every second; three consecutive refresh failures trigger restoration and suspension (about three seconds, plus operation time). If the daemon or host disappears without restoring, recovery depends on each target and gateway's ARP neighbor-cache timers, so there is no universal recovery-time guarantee. These timings have not been measured across endpoint operating systems. Startup fails closed if any configured target cannot be verified; remove or update an offline target's policy before restarting the daemon.

## Tests

```sh
cargo test -p ow-core --offline
PYTHONPATH=ow-cli/src python3 -m unittest discover -s ow-cli/tests -v
```

Run `cargo run -p ow-core -- --config /path/to/core.toml --restore-all` to restore saved network state and exit. See [`docs/ipc.md`](docs/ipc.md) for RPC schemas, rate bounds, ARP scan limits, teardown behavior, and limitations. The ow-core config parser intentionally accepts only the flat TOML subset used by the example file.
