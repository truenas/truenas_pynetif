# truenas_pynetif

Python library that TrueNAS middleware uses to query and configure Linux network interfaces. It talks to the kernel over netlink and has no dependencies outside the standard library.

## Packages

| Package | Purpose |
|---------|---------|
| `address` | Links, addresses, routes, rules and stats (rtnetlink). Create bonds, bridges, VLANs and dummy links. |
| `configure` | Bring a bond, bridge or VLAN to a desired state. |
| `ethtool` | Link modes, features, FEC, private flags, RSS and the traffic counters of a port, which include RDMA (ethtool netlink). |
| `rdma` | RDMA devices and their network interfaces (RDMA netlink). |
| `diag` | Socket information (sock_diag). |
| `netlink` | Shared netlink code, exceptions and result dataclasses. |

## Usage

The caller opens a socket with a context manager and passes it to each function.

```python
from truenas_pynetif.address.netlink import get_links, netlink_route

with netlink_route() as sock:
    for name, link in get_links(sock).items():
        print(name, link.mtu)
```

`get_links(sock, stats=True)` also gives the counters of each interface in `link.stats`.

`ethtool` is different. `get_ethtool()` returns a connection that it keeps for the current context.

```python
from truenas_pynetif.ethtool import get_ethtool

print(get_ethtool().get_link_modes("eth0")["speed"])
```

## Checks

```sh
mypy truenas_pynetif/
ruff check truenas_pynetif
ruff format --check truenas_pynetif
```
