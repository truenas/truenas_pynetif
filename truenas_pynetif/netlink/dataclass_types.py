from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True, frozen=True, kw_only=True)
class AddressInfo:
    """Network address information."""

    # Fields used for equality and hashing
    family: int
    prefixlen: int
    address: str
    broadcast: str | None = None
    # Fields below are informational only - not used for equality/hashing
    flags: int = field(default=0, compare=False, hash=False)
    scope: int = field(default=0, compare=False, hash=False)
    index: int = field(default=0, compare=False, hash=False)
    ifname: str | None = field(default=None, compare=False, hash=False)
    local: str | None = field(default=None, compare=False, hash=False)
    label: str | None = field(default=None, compare=False, hash=False)
    # Extended fields from IFA_PROTO and IFA_CACHEINFO
    proto: int | None = field(default=None, compare=False, hash=False)
    valid_lft: int | None = field(default=None, compare=False, hash=False)
    preferred_lft: int | None = field(default=None, compare=False, hash=False)

    def asdict(self, stats: bool = False) -> dict[str, str | int]:
        """Convert to dict format compatible with InterfaceAddress.asdict()."""
        if self.family == 2:  # ipv4 AF_INET
            af_name = "INET"
        elif self.family == 10:  # ipv6 AF_INET6
            af_name = "INET6"
        else:
            af_name = "LINK"

        result: dict[str, str | int] = {
            "type": af_name,
            "address": self.address,
        }
        if self.prefixlen:
            result["netmask"] = self.prefixlen
        if self.broadcast:
            result["broadcast"] = self.broadcast
        return result


@dataclass(slots=True, frozen=True, kw_only=True)
class LinkInfo:
    """Network link/interface information."""

    # Core fields
    index: int
    flags: int
    mtu: int
    operstate: int
    address: str | None = None
    perm_address: str | None = None
    broadcast: str | None = None
    # Extended fields
    txqlen: int = 0
    min_mtu: int = 0
    max_mtu: int = 0
    carrier: bool = False
    carrier_changes: int = 0
    num_tx_queues: int = 1
    num_rx_queues: int = 1
    # Master device index (for bond members, bridge ports, etc.)
    master: int | None = None
    # Parent device info (for USB detection, etc.)
    parentbus: str | None = None
    parentdev: str | None = None
    # Alternate names
    altnames: tuple[str, ...] = ()
    # Link kind (bond, bridge, vlan, etc.)
    kind: str | None = None
    # Bond-specific (only when kind == "bond")
    bond_mode: int | None = None
    bond_miimon: int | None = None
    bond_xmit_hash_policy: int | None = None
    bond_lacpdu_rate: int | None = None
    bond_primary: int | None = None
    # Bridge-specific (only when kind == "bridge")
    bridge_stp_state: int | None = None
    bridge_priority: int | None = None
    # VLAN-specific (only when kind == "vlan")
    vlan_id: int | None = None
    vlan_parent: int | None = None
    # Counters (only from get_links with stats=True)
    stats: LinkStats | None = None


@dataclass(slots=True, frozen=True, kw_only=True)
class LinkStats:
    """Interface counters from rtnl_link_stats64.

    The fields must have the same names and the same order as in the kernel struct."""

    rx_packets: int
    tx_packets: int
    rx_bytes: int
    tx_bytes: int
    rx_errors: int
    tx_errors: int
    rx_dropped: int
    tx_dropped: int
    multicast: int
    collisions: int
    rx_length_errors: int
    rx_over_errors: int
    rx_crc_errors: int
    rx_frame_errors: int
    rx_fifo_errors: int
    rx_missed_errors: int
    tx_aborted_errors: int
    tx_carrier_errors: int
    tx_fifo_errors: int
    tx_heartbeat_errors: int
    tx_window_errors: int
    rx_compressed: int
    tx_compressed: int
    rx_nohandler: int
    rx_otherhost_dropped: int


@dataclass(slots=True, frozen=True, kw_only=True)
class MACStats:
    """Traffic counters of the MAC of a physical port.

    They include traffic that the network stack does not see, such as RDMA, so they are higher than
    the counters in LinkStats. The bytes include the Ethernet header and the FCS."""

    rx_packets: int
    tx_packets: int
    rx_bytes: int
    tx_bytes: int


@dataclass(slots=True, frozen=True, kw_only=True)
class RouteInfo:
    """Routing table entry information."""

    family: int
    dst_len: int
    table: int
    protocol: int
    scope: int
    route_type: int
    flags: int
    dst: str | None = None
    gateway: str | None = None
    prefsrc: str | None = None
    oif: int | None = None
    oif_name: str | None = None
    priority: int | None = None


@dataclass(slots=True, frozen=True, kw_only=True)
class RuleInfo:
    """FIB rule information."""

    family: int
    src_len: int
    dst_len: int
    table: int
    action: int
    priority: int | None = None
    src: str | None = None
    dst: str | None = None
    iifname: str | None = None
    fwmark: int | None = None
    protocol: int | None = None


@dataclass(slots=True, frozen=True, kw_only=True)
class InetDiagSockInfo:
    """Inet socket diagnostic information obtained from NETLINK_SOCK_DIAG.

    Represents a single IPv4 or IPv6 socket entry from the kernel's
    socket table, including connection endpoints and ownership."""

    family: int
    state: int
    src: str
    sport: int
    dst: str
    dport: int
    uid: int
    inode: int


@dataclass(slots=True, frozen=True, kw_only=True)
class RDMALinkInfo:
    """RDMA device and the network interface behind one of its ports."""

    rdma: str
    netdev: str
