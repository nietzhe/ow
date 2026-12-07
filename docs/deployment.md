# Install and operate `ow-core`

The supported deployment is a systemd service running as the locked `ow` system account. Do not use `setcap` as the normal deployment: file capabilities do not propagate to child processes such as `nft`, `tc`, `ip`, and `dbus-monitor`.

## Build

Install Rust/Cargo, Python 3.12+, `uv`, and the runtime packages `nftables`, `iproute2`, `dbus`, and systemd using your distribution's package manager. Run from the project root:

```sh
cargo test --workspace --offline
PYTHONPATH=ow-cli/src python3 -m unittest discover -s ow-cli/tests -v
cargo build --release --locked -p ow-core
uv build --project ow-cli --out-dir ow-cli/dist
```

The daemon binary is `target/release/ow-core`; the CLI wheel is `ow-cli/dist/ow_cli-0.1.0-py3-none-any.whl`.

## Install

Install the system account and directories, then the binary and service files:

```sh
sudo install -Dm0644 deploy/ow.sysusers.conf /etc/sysusers.d/ow.conf
sudo systemd-sysusers /etc/sysusers.d/ow.conf
sudo install -Dm0644 deploy/ow.tmpfiles.conf /etc/tmpfiles.d/ow.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/ow.conf
sudo install -Dm0755 target/release/ow-core /usr/local/bin/ow-core
sudo install -Dm0644 deploy/ow-core.service /etc/systemd/system/ow-core.service
sudo install -d -o root -g ow -m 0750 /etc/ow
sudo install -m 0640 -o root -g ow deploy/core.example.toml /etc/ow/core.toml
```

Add your login account to the socket-access group, then start a new login session:

```sh
sudo usermod -aG ow "$USER"
id -u "$USER"
getent group ow | cut -d: -f3
```

Edit `/etc/ow/core.toml` as root. Replace the sample IDs with the numeric values above (`allowed_uids` gets your UID; `allowed_gids` gets the `ow` GID), and set `lan_interface` to your wired Ethernet interface. Keep the production paths `/run/ow/control.sock` and `/var/lib/ow/state.json`. The config is readable by root and group `ow`; do not make it world-writable.

Install the CLI for your login user (no `sudo`):

```sh
uv tool install ./ow-cli/dist/ow_cli-0.1.0-py3-none-any.whl
```

Ensure `~/.local/bin` is on your `PATH`. Then enable the daemon:

```sh
sudo systemd-analyze verify /etc/systemd/system/ow-core.service
sudo systemctl daemon-reload
sudo systemctl enable --now ow-core.service
systemctl status ow-core.service
ow ping
ow status
```

`ow scan` discovers devices and updates `~/.config/ow/devices.toml`; use `ow devices` and the other CLI commands without `sudo`. The service creates `/run/ow` and `/var/lib/ow` with systemd's `RuntimeDirectory=` and `StateDirectory=` settings. The socket is mode `0660`, owned by `ow:ow`.

The unit grants only `CAP_NET_ADMIN` and `CAP_NET_RAW`, sets `NoNewPrivileges=yes`, and allows the address families used by the daemon. It intentionally does not enable `ProtectKernelTunables`, because the daemon must toggle and restore network sysctls. `ExecStopPost` runs `ow-core --restore-all` after service exit. On startup, each configured target must answer ARP with its saved MAC; remove or update offline target policies before restarting. Enforcement is IPv4-only and bypasses such as IPv6, VPNs, static ARP, and MAC rotation remain possible.

## Stop, recover, and uninstall

Stopping the service runs the restore hook. Verify it completed before deleting the state file or uninstalling the service:

```sh
sudo systemctl disable --now ow-core.service
sudo journalctl -u ow-core.service -b --no-pager
sudo /usr/local/bin/ow-core --config /etc/ow/core.toml --restore-all
```

If restoration reports an error (for example, the LAN NIC MAC changed), keep `/var/lib/ow/state.json` and resolve the network issue before removing files. Once restoration succeeds, uninstall the CLI as your login user and remove service/package files:

```sh
uv tool uninstall ow-cli
# keep a copy of saved policy before removing the state directory (optional).
sudo cp -a /var/lib/ow/state.json /root/ow-state-backup.json

sudo rm -f /etc/systemd/system/ow-core.service
sudo rm -f /etc/sysusers.d/ow.conf /etc/tmpfiles.d/ow.conf
sudo systemctl daemon-reload
sudo gpasswd -d "$USER" ow
sudo rm -f /usr/local/bin/ow-core /etc/ow/core.toml /var/lib/ow/state.json
sudo rmdir /run/ow /var/lib/ow /etc/ow
sudo userdel ow
sudo groupdel ow
```

The state-file removal deletes saved policy; back it up first if you may reinstall later. Optionally remove `~/.config/ow/devices.toml`. Deleting `/run/ow` or `/var/lib/ow` is safe only after the restore hook succeeds.
