import socket

from truenas_pynetif.address._link_helpers import (
    _create_link,
    _resolve_index,
    add_member,
    get_members,
    rem_member,
    send_link_msg,
    set_link_info,
)
from truenas_pynetif.address.constants import (
    IFLAAttr,
    IFLABridgeAttr,
    IFLABrPortAttr,
    IFLAInfoAttr,
    RTMType,
)
from truenas_pynetif.netlink._core import (
    pack_nlattr_nested,
    pack_nlattr_str,
    pack_nlattr_u8,
    pack_nlattr_u16,
    pack_nlattr_u32,
)
from truenas_pynetif.netlink.dataclass_types import LinkInfo

__all__ = (
    "create_bridge",
    "bridge_add_member",
    "bridge_rem_member",
    "get_bridge_members",
    "set_bridge_learning",
    "set_bridge_priority",
    "set_bridge_stp",
)


def create_bridge(
    sock: socket.socket,
    name: str,
    members: list[str] | None = None,
    *,
    members_index: list[int] | None = None,
    stp: bool | None = True,
    priority: int | None = 32768,
) -> None:
    """Create a bridge interface.

    Args:
        sock: Netlink socket from netlink_route()
        name: Name for the new bridge interface
        members: List of interface names to add as bridge members (mutually exclusive with members_index)
        members_index: List of interface indexes to add as bridge members (mutually exclusive with members)
        stp: Enable or disable Spanning Tree Protocol
        priority: Bridge priority for STP (0-65535, lower = higher priority, default 32768)
    """
    if members and members_index:
        raise ValueError("members and members_index are mutually exclusive")

    info_data = b""
    if stp is not None:
        info_data += pack_nlattr_u32(IFLABridgeAttr.STP_STATE, 1 if stp else 0)
    if priority is not None:
        info_data += pack_nlattr_u16(IFLABridgeAttr.PRIORITY, priority)

    _create_link(sock, name, "bridge", info_data=info_data)

    if members or members_index:
        bridge_index = socket.if_nametoindex(name)
        if members:
            for member in members:
                bridge_add_member(sock, member, master_index=bridge_index)
        elif members_index:
            for idx in members_index:
                bridge_add_member(sock, index=idx, master_index=bridge_index)


def get_bridge_members(
    links: dict[str, LinkInfo],
    name: str | None = None,
    *,
    index: int | None = None,
) -> tuple[tuple[str, int], ...]:
    """Get the members of a bridge interface.

    Args:
        links: Link information dict from get_links()
        name: Bridge interface name (mutually exclusive with index)
        index: Bridge interface index (mutually exclusive with name)

    Returns:
        Tuple of (name, index) tuples for each member interface.
    """
    return get_members(links, name, index)


def bridge_add_member(
    sock: socket.socket,
    name: str | None = None,
    *,
    index: int | None = None,
    master: str | None = None,
    master_index: int | None = None,
) -> None:
    """Add an interface as a member of a bridge.

    Args:
        sock: Netlink socket from netlink_route()
        name: Name of interface to add (mutually exclusive with index)
        index: Index of interface to add (mutually exclusive with name)
        master: Name of the bridge interface (mutually exclusive with master_index)
        master_index: Index of the bridge interface (mutually exclusive with master)
    """
    add_member(sock, name, index, master, master_index)


def bridge_rem_member(
    sock: socket.socket,
    name: str | None = None,
    *,
    index: int | None = None,
) -> None:
    """Remove an interface from its bridge.

    Args:
        sock: Netlink socket from netlink_route()
        name: Name of interface to remove (mutually exclusive with index)
        index: Index of interface to remove (mutually exclusive with name)
    """
    rem_member(sock, name, index)


def set_bridge_learning(
    sock: socket.socket,
    enable: bool,
    name: str | None = None,
    *,
    index: int | None = None,
) -> None:
    """Enable or disable learning on a bridge port.

    Args:
        sock: Netlink socket from netlink_route()
        enable: True to enable learning, False to disable
        name: Bridge port interface name (mutually exclusive with index)
        index: Bridge port interface index (mutually exclusive with name)
    """
    index = _resolve_index(name, index)

    # Bridge port attributes nested in LINKINFO/SLAVE_KIND/SLAVE_DATA
    slave_data = pack_nlattr_u8(IFLABrPortAttr.LEARNING, 1 if enable else 0)
    linkinfo = pack_nlattr_str(IFLAInfoAttr.SLAVE_KIND, "bridge")
    linkinfo += pack_nlattr_nested(IFLAInfoAttr.SLAVE_DATA, slave_data)
    send_link_msg(sock, RTMType.NEWLINK, index, pack_nlattr_nested(IFLAAttr.LINKINFO, linkinfo))


def set_bridge_priority(
    sock: socket.socket,
    priority: int,
    name: str | None = None,
    *,
    index: int | None = None,
) -> None:
    """Set the STP priority of a bridge interface.

    Args:
        sock: Netlink socket from netlink_route()
        priority: Bridge priority (0-65535, lower = higher priority, default 32768)
        name: Bridge interface name (mutually exclusive with index)
        index: Bridge interface index (mutually exclusive with name)
    """
    index = _resolve_index(name, index)
    set_link_info(sock, index, "bridge", pack_nlattr_u16(IFLABridgeAttr.PRIORITY, priority))


def set_bridge_stp(
    sock: socket.socket,
    stp: bool,
    name: str | None = None,
    *,
    index: int | None = None,
) -> None:
    """Enable or disable Spanning Tree Protocol on a bridge interface.

    Args:
        sock: Netlink socket from netlink_route()
        stp: True to enable STP, False to disable
        name: Bridge interface name (mutually exclusive with index)
        index: Bridge interface index (mutually exclusive with name)
    """
    index = _resolve_index(name, index)
    set_link_info(sock, index, "bridge", pack_nlattr_u32(IFLABridgeAttr.STP_STATE, 1 if stp else 0))
