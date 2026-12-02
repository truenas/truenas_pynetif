from dataclasses import dataclass
import time
from types import MappingProxyType
from typing import Any

from truenas_pynetif.address.constants import AddressFamily, IFOperState
from truenas_pynetif.address.netlink import (
    AddressInfo,
    LinkInfo,
    get_addresses,
    get_links,
    netlink_route,
)
from truenas_pynetif.bits import InterfaceFlags
from truenas_pynetif.ethernet_settings import EthernetHardwareSettings
from truenas_pynetif.interface import CLONED_PREFIXES
from truenas_pynetif.netlink import DumpInterrupted
from truenas_pynetif.utils import INTERNAL_INTERFACES

__all__ = (
    "InterfaceState",
    "address_to_alias_dict",
    "flags_to_names",
    "list_interface_states",
)

# Map operstate int to link state string
_OPERSTATE_TO_LINK_STATE = MappingProxyType(
    {
        IFOperState.UNKNOWN: "LINK_STATE_UNKNOWN",
        IFOperState.NOTPRESENT: "LINK_STATE_NOTPRESENT",
        IFOperState.DOWN: "LINK_STATE_DOWN",
        IFOperState.LOWERLAYERDOWN: "LINK_STATE_LOWERLAYERDOWN",
        IFOperState.TESTING: "LINK_STATE_TESTING",
        IFOperState.DORMANT: "LINK_STATE_DORMANT",
        IFOperState.UP: "LINK_STATE_UP",
    }
)


def flags_to_names(flags: int) -> list[str]:
    """Convert interface flags bitmask to list of flag names."""
    return [f.name for f in InterfaceFlags if flags & f and f.name]


def address_to_alias_dict(addr: AddressInfo) -> dict[str, str | int]:
    """Convert AddressInfo to the alias dict format expected by middleware."""
    if addr.family == AddressFamily.INET:
        af_name = "INET"
    elif addr.family == AddressFamily.INET6:
        af_name = "INET6"
    else:
        af_name = "LINK"

    result: dict[str, str | int] = {
        "type": af_name,
        "address": addr.address,
        "netmask": addr.prefixlen,
    }
    if addr.broadcast:
        result["broadcast"] = addr.broadcast
    return result


@dataclass(slots=True)
class InterfaceState:
    """
    Interface state information from netlink.

    Provides the same interface as the old Interface class for use in
    middleware's query() method.
    """

    name: str
    link: LinkInfo
    addresses: list[AddressInfo]

    @property
    def cloned(self) -> bool:
        """Whether this is a cloned/virtual interface."""
        return self.name.startswith(CLONED_PREFIXES) or self.name.startswith(INTERNAL_INTERFACES)

    @property
    def bus(self) -> str | None:
        """Parent bus type (e.g., 'usb', 'pci')."""
        return self.link.parentbus

    def asdict(self, address_stats: bool = False, vrrp_config: list[Any] | None = None) -> dict[str, Any]:
        """
        Build interface state dict compatible with Interface.asdict().

        This format is expected by middleware's iface_extend() method.
        """
        link = self.link
        try:
            operstate_enum = IFOperState(link.operstate)
            link_state = _OPERSTATE_TO_LINK_STATE.get(operstate_enum, f"LINK_STATE_{link.operstate}")
        except ValueError:
            link_state = f"LINK_STATE_{link.operstate}"

        # Build aliases from addresses (only INET and INET6)
        aliases = [
            address_to_alias_dict(addr)
            for addr in self.addresses
            if addr.family in (AddressFamily.INET, AddressFamily.INET6)
        ]

        state = {
            "name": self.name,
            "orig_name": self.name,
            "description": self.name,
            "mtu": link.mtu,
            "cloned": self.cloned,
            "flags": flags_to_names(link.flags),
            "nd6_flags": [],  # Not parsed yet - rarely used
            "capabilities": [],
            "link_state": link_state,
            "media_type": "",
            "media_subtype": "",
            "active_media_type": "",
            "active_media_subtype": "",
            "supported_media": [],
            "media_options": None,
            "link_address": link.address or "",
            "permanent_link_address": link.perm_address,
            "hardware_link_address": link.perm_address or link.address or "",
            "aliases": aliases,
            "vrrp_config": vrrp_config,
            "rx_queues": link.num_rx_queues,
            "tx_queues": link.num_tx_queues,
        }

        # Add ethtool info (capabilities, media, FEC)
        with EthernetHardwareSettings(self.name) as dev:
            state.update(
                {
                    "capabilities": dev.enabled_capabilities,
                    "supported_media": dev.supported_media,
                    "media_type": dev.media_type,
                    "media_subtype": dev.media_subtype,
                    "active_media_type": dev.active_media_type,
                    "active_media_subtype": dev.active_media_subtype,
                    "fec_mode": dev.fec_mode,
                }
            )

        # Bond-specific fields
        if self.name.startswith("bond"):
            state.update(self.get_bond_info())

        # VLAN-specific fields
        if self.name.startswith("vlan"):
            state.update(self.get_vlan_info())

        return state

    def get_bond_info(self) -> dict[str, Any]:
        """Get bond/lagg specific info from sysfs."""
        result: dict[str, Any] = {
            "protocol": None,
            "ports": [],
            "xmit_hash_policy": None,
            "lacpdu_rate": None,
        }

        try:
            # Read bond mode from sysfs
            with open(f"/sys/class/net/{self.name}/bonding/mode") as f:
                mode_str = f.read().strip().split()[0]
                # Map kernel mode names to our enum
                mode_map = {
                    "balance-rr": "ROUNDROBIN",
                    "active-backup": "FAILOVER",
                    "balance-xor": "LOADBALANCE",
                    "broadcast": "BROADCAST",
                    "802.3ad": "LACP",
                    "balance-tlb": "LOADBALANCE",
                    "balance-alb": "LOADBALANCE",
                }
                result["protocol"] = mode_map.get(mode_str, mode_str.upper())

            # Read ports/slaves
            with open(f"/sys/class/net/{self.name}/bonding/slaves") as f:
                slaves = f.read().strip().split()
                result["ports"] = [{"name": p, "flags": []} for p in slaves]

            # Read xmit_hash_policy
            with open(f"/sys/class/net/{self.name}/bonding/xmit_hash_policy") as f:
                policy = f.read().strip().split()[0]
                result["xmit_hash_policy"] = policy

            # Read lacpdu_rate (only for LACP mode)
            if result["protocol"] == "LACP":
                with open(f"/sys/class/net/{self.name}/bonding/lacp_rate") as f:
                    rate = f.read().strip().split()[0]
                    result["lacpdu_rate"] = rate

        except (OSError, IndexError):
            pass

        return result

    def get_vlan_info(self) -> dict[str, Any]:
        """Get VLAN specific info."""
        result: dict[str, Any] = {
            "parent": None,
            "tag": None,
            "pcp": None,
        }

        try:
            # Read VLAN info from /proc/net/vlan/<name>
            with open(f"/proc/net/vlan/{self.name}") as f:
                for line in f:
                    if "VID:" in line:
                        parts = line.split()
                        vid_idx = parts.index("VID:")
                        result["tag"] = int(parts[vid_idx + 1])
                    elif "Device:" in line:
                        parts = line.split()
                        dev_idx = parts.index("Device:")
                        result["parent"] = parts[dev_idx + 1]
        except (OSError, ValueError, IndexError):
            pass

        return result


def list_interface_states(timeout: float = 5.0) -> dict[str, InterfaceState]:
    """
    Get all network interfaces using pure netlink.

    Returns a dict mapping interface name to InterfaceState.
    Retries on DumpInterrupted (kernel signals inconsistent dump)
    with 200ms sleep between attempts up to `timeout` seconds
    (clamped to 2-30s).
    """
    deadline = time.monotonic() + max(2.0, min(timeout, 30.0))
    while True:
        try:
            with netlink_route() as sock:
                # Get all links
                links = get_links(sock)

                # Get all addresses with interface names
                all_addresses = get_addresses(sock)

            # Group addresses by interface name
            addresses_by_name: dict[str, list[AddressInfo]] = {}
            for addr in all_addresses:
                if addr.ifname:
                    if addr.ifname not in addresses_by_name:
                        addresses_by_name[addr.ifname] = []
                    addresses_by_name[addr.ifname].append(addr)

            # Build InterfaceState objects
            result: dict[str, InterfaceState] = {}
            for name, link in links.items():
                result[name] = InterfaceState(
                    name=name,
                    link=link,
                    addresses=addresses_by_name.get(name, []),
                )

            return result

        except DumpInterrupted:
            if time.monotonic() < deadline:
                time.sleep(0.2)
                continue
            raise
