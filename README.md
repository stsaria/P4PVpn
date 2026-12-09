# P4PVpn

P4PVpn is an IPv6 overlay VPN built on P4PCore. It derives a virtual IPv6
address from the node's Ed25519 public key and carries IPv6 packets through a
Linux TUN interface. SecureNet provides encrypted peer connections.

## Requirements

- Linux with `/dev/net/tun`
- Python 3.13 or newer when running from source
- Root privileges, or equivalent capabilities, to create the TUN interface
  and configure routes

## Run from source

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install .
sudo .venv/bin/python -m P4PVpn
```

On first start, the program creates `p4pvpn-config.json` in the current
directory if it does not exist. Edit it and restart the program to apply
settings. `--configFile PATH` selects a different configuration file; a
missing file at that path is also created.

The program generates an Ed25519 private key at `privateKeyFile` if one is not
provided. Keep this file private and preserve it to retain the node's identity.
Discovered nodes are saved to `nodeStateFile`.

## Configuration

The configuration file is JSON. Common settings include:

- `listenHostV4`, `listenHostV6`, and `listenPort`: UDP bind addresses and
  port. Configure the port and firewall so peers can reach this node.
- `bootstrapNodes`: address/port pairs used for initial node discovery.
- `vpnPeerNodes`: hexadecimal Ed25519 public keys permitted as VPN peers.
  Bootstrap addresses alone do not authorize a peer.
- `privateKeyFile` and `nodeStateFile`: paths for the private key and
  persisted discovery state.
- `tunName`: TUN interface name in single-worker mode. In multi-worker mode it
  is used as the name prefix; each data worker gets a process-specific name.
- `workers`: `0` selects the number of CPUs available to the process;
  `1` runs a single process; values greater than `1` are the total process
  count, including one communication process.

In multi-worker mode, the communication process handles discovery and session
setup, while data workers handle secure data packets. After session state is
synchronized, a packet received by the wrong data worker is forwarded directly
to its owner with one IPC hop. Before synchronization, it is routed through
the communication process.

## Linux binary

Version-tag builds publish a single-file Linux x86_64 executable and Python
package artifacts on the GitHub Releases page. To run the executable:

```bash
chmod +x P4PVpn-linux-x86_64
sudo ./P4PVpn-linux-x86_64
```

The binary creates its configuration and state files in the current directory
on first start, just like the source version.

The repository also includes `install.sh`. Running `sudo ./install.sh` installs
the latest available release and a systemd service. Use `sudo ./install.sh
--help` to see the source-install and uninstall options.
