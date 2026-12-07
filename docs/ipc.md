# IPC and policy contract

The daemon listens on `/run/ow/control.sock` by default. The socket mode is `0660`; its group is inherited from the daemon process, which must run with the intended `ow` group. Every connection is checked using Linux `SO_PEERCRED`; a peer is allowed when its UID is in `allowed_uids` or its primary/supplementary GIDs intersect `allowed_gids` in the daemon config.

Each request is one UTF-8 JSON object followed by `\n`. The protocol is JSON-RPC 2.0 with required extension field `ow_version: 1`. Requests have exactly `jsonrpc`, `ow_version`, `method`, and `id`, plus method-specific `params` when required. `id` is a string or number. Unknown fields are rejected.

## Methods

`ping`, `status`, and `discover` accept no parameters (`params` may be omitted or `{}`). Policy methods require a `params` object:

```json
{"jsonrpc":"2.0","ow_version":1,"method":"discover","id":1}
{"jsonrpc":"2.0","ow_version":1,"method":"pause","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":2}
{"jsonrpc":"2.0","ow_version":1,"method":"rule.set","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10","rule_id":"block-quic","action":"block","protocol":"udp","port":443,"destination":"198.51.100.0/24"},"id":3}
{"jsonrpc":"2.0","ow_version":1,"method":"limit.set","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10","upload_rate":"512kbit","download_rate":"1.5mbit"},"id":4}
{"jsonrpc":"2.0","ow_version":1,"method":"limit.clear","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":5}
```

- `discover`: sweeps the configured interface's IPv4 subnet with ARP and returns `devices`, each with IPv4, MAC (`device_id`), bundled OUI vendor if known, reverse-DNS hostname if available, and `randomized_mac`. Scans are capped at 4096 host addresses; the bundled OUI data is intentionally a small sample.
- `pause` / `resume`: `device_id` is a unicast MAC and `ipv4` is its current unicast IPv4 address. Resume removes only the pause; rules remain.
- `rule.set`: requires `rule_id` (1–32 ASCII letters, digits, `_` or `-`), `action` (`allow` or `block`), and `protocol` (`tcp`, `udp`, or `icmp`). TCP/UDP require `port` in `1..=65535`; ICMP does not accept a port. Optional `destination` is an IPv4 address or CIDR. Setting an existing rule ID replaces it.
- `rule.clear`: requires `device_id`, `ipv4`, and `rule_id`.
- `limit.set`: requires `device_id`, the current `ipv4`, and `upload_rate` / `download_rate` strings. Rates use decimal `bit`, `kbit`, `mbit`, or `gbit` units, allow up to three fractional digits, and are bounded to `8kbit`–`10gbit` (for example, `512kbit` and `1.5mbit`).
- `limit.clear`: requires `device_id` and the current `ipv4`.

Rules match both directions for the selected device. `destination` refers to the remote host in either direction. Allow rules precede block rules within ow's chain; pause drops the device's IPv4 traffic before either. The chain is at forward priority `10` with policy `accept`; an accept here does not override drops in other host firewall chains. Only `table inet ow` is changed. The daemon marks its table and refuses to replace or delete an unmarked table with that name.

The state file defaults to `/var/lib/ow/state.json` (`state_path` in config), is capped at 8 MiB, and is atomically replaced with mode `0600`. It records desired policy, observations, and the ARP targets and original sysctl values before network enforcement is enabled. Startup first restores any saved runtime snapshot, removes stale owned nft/tc state, scans for tracked MACs with changed IPv4 addresses, then verifies targets and reapplies policy. Startup remains fail-closed if any configured target cannot be verified; remove or update an offline target's policy before restarting. Clean shutdown restores ARP entries, sysctls, tc, and the owned nft table, retaining desired policy. `ow-core --config /etc/ow/core.toml --restore-all` performs the same restoration and exits; this is intended for service stop hooks.

`status` returns `state`, `enforcement_enabled`, `network_enforcement_active`, `revision`, and per-device MAC, policy IPv4, observed IPv4, `enforced`, `stale`, `last_seen_unix`, pause state, rule count, optional configured upload/download rates, measured upload/download bits per second, and `ipv6_bypass_possible` plus guidance. Measurements are counter deltas between status samples; the first sample is `null`. If tc counters cannot be read, `tc_measurement_error` explains why. A tracked device is stale after five minutes without a successful ARP observation. During suspend/dead-man recovery, status reports `state: "suspended"` and `enforced: false`.

Any active device enforcement requires `lan_interface` in the daemon config. The daemon refuses wireless interfaces unless started with `--allow-wireless`; Wi-Fi relaying can substantially reduce throughput. ARP redirection updates only selected policy targets and the gateway, refreshes every second, and sends three corrective rounds on restore. Three consecutive redirect-refresh failures trigger fail-safe restoration. Every 10 seconds, the daemon ARP-scans the subnet (capped at 4096 hosts), reconciles tracked devices by MAC, and updates policy only when the new IP answers with the expected MAC. Ambiguous MAC-to-IP observations are ignored. IPv6 bypass status comes from global IPv6 neighbor entries returned by `/usr/sbin/ip`; lookup failure is treated conservatively as possible bypass. The host saves and restores `ip_forward`, interface `send_redirects`, and `all.send_redirects`; it does not alter `rp_filter`. `PrepareForSleep` handling depends on `/usr/bin/dbus-monitor` and access to the system bus. After the host is powered off or killed, target recovery depends on each device's neighbor-cache timers; this bound has not yet been measured. Enforcement remains IPv4-only. Namespace integration and rate-accuracy tests are still outstanding.

## Framing and errors

A request body is capped by `max_request_bytes` (default 16384 bytes, excluding newline); per-connection token bucket defaults to 10 requests/second, burst 20. Incomplete frames time out after 30 seconds. Policy size is bounded to 1024 devices, 256 rules per device, and 4096 total rules.

Success responses have exactly `jsonrpc`, `ow_version`, `id`, and `result`; errors replace `result` with `error`:

```json
{"jsonrpc":"2.0","ow_version":1,"id":3,"result":{"updated":true}}
{"jsonrpc":"2.0","ow_version":1,"id":3,"error":{"code":-32602,"message":"invalid params"}}
```

| Code | Meaning |
|---:|---|
| `-32700` | Malformed JSON. |
| `-32600` | Invalid request/schema, oversized frame, or missing final newline. |
| `-32601` | Unknown or not-yet-implemented method. |
| `-32602` | Invalid parameters or policy validation failure. |
| `-32603` | Reserved internal error. |
| `-32001` | Unsupported `ow_version`. |
| `-32002` | Per-connection rate limit exceeded; connection closes after the error. |
| `-32010` | Policy persistence, discovery, nftables, traffic-control, or network setup failed. |

The nft command is executed as `/usr/sbin/nft -f -` with a generated stdin ruleset, never through a shell. Traffic control uses `/usr/sbin/tc` with argv only. ARP uses a bound Linux `AF_PACKET` raw socket; payloads are neither captured nor logged. Enforcement requires `CAP_NET_ADMIN` and `CAP_NET_RAW`.
