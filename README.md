# P4PVpn

P4PVpn is an IPv6 overlay VPN built on P4PCore. It derives an IPv6 address
from an ML-DSA-65 public key and sends IPv6 packets through a Linux TUN
interface.

## Requirements

- Linux with `/dev/net/tun`
- Python 3.13 or newer for source installation
- `CAP_NET_ADMIN` for P4PVpn to create the TUN interface and configure routes

## Get started

The repository includes `install.sh`. Running:

```bash
sudo ./install.sh
```

downloads the latest release binary to `/usr/local/bin/p4pvpn`, creates a
systemd service for the non-root `p4pvpn` user, and stores runtime files in
`/var/lib/p4pvpn`.

Useful installer options:

```bash
sudo ./install.sh --user NAME
sudo ./install.sh --source
sudo ./install.sh --prerelease
sudo ./install.sh --uninstall
sudo ./install.sh --uninstall --purge
sudo ./install.sh --help
```

`--source` installs P4PVpn from the `d` branch under `/opt/p4pvpn`.
`--prerelease` installs the latest GitHub pre-release binary.
`--uninstall --purge` removes runtime files; without `--purge`, they are kept.

## Configuration

The configuration file is JSON. Common settings:

- `listenHostV4`, `listenHostV6`, and `listenPort`: UDP bind addresses and
  port. `listenPort: 0` selects an available UDP port automatically.
  Configure the selected port and firewall so peers can reach this node.
- `bootstrapNodes`: Base64-encoded NodeIdentify IDs or `host:port` values used
  for initial node discovery.
- `vpnPeerNodes`: allowed ML-DSA-65 public keys (3904 hexadecimal characters,
  or 1952 bytes). Bootstrap addresses alone do not authorize a peer.
- `privateKeyFile` and `nodeStateFile`: paths for the private key and
  persisted discovery state. If `privateKey` is empty or omitted, P4PVpn
  generates and stores an ML-DSA-65 seed in `privateKeyFile`. The default
  node-state file is `p4pvpn-nodes.txt`.
- `tunName`: TUN interface name in single-worker mode. In multi-worker mode it
  is used as the name prefix; each data worker gets a process-specific name.
- `workers`: `0` selects the number of CPUs available to the process;
  `1` runs a single process; values greater than `1` are the total process
  count, including one communication process.

Useful CLI options:

- `--getPublicKey` (`-g`) prints this node's public key.
- `--addBootstrapNode VALUE` (`-b`) adds a bootstrap NodeIdentify ID or
  `host:port` to the configuration.
- `--addNode VALUE` (`-n`) adds a Base64 NodeIdentify ID to node state.
- `--addPeerPublicKey VALUE` (`-p`) adds an allowed ML-DSA-65 public key
  to the configuration.

Use `-h` or `--help` for the full option list.

## Release binary

Version-tag builds publish a single-file Linux x86_64 executable on the
GitHub Releases page. Download it, make it executable, and grant it
`CAP_NET_ADMIN`:

```bash
chmod +x P4PVpn-linux-x86_64
sudo setcap cap_net_admin+ep ./P4PVpn-linux-x86_64
./P4PVpn-linux-x86_64
```

The binary creates configuration and state files in the current directory.

## Run from source

```bash
python3 -m venv --copies .venv
. .venv/bin/activate
python -m pip install .
sudo setcap cap_net_admin+ep .venv/bin/python3
.venv/bin/python -m P4PVpn
```

`--copies` keeps the interpreter separate from the system Python. Run P4PVpn
as a normal user. Verify or reapply the capability after recreating the
interpreter:

```bash
getcap .venv/bin/python3
sudo setcap cap_net_admin+ep .venv/bin/python3
```

On first start, P4PVpn creates `p4pvpn-config.json` in the current directory.
Use `--configFile PATH` to select another file. The private key seed is stored
at `privateKeyFile`; keep it private to preserve the node's identity.
