from __future__ import annotations

import errno
import ipaddress
import socket
import struct

from truenas_pynetif.address._link_helpers import resolve_index
from truenas_pynetif.address.constants import (
    AddressFamily,
    IFAAttr,
    RTMType,
    RTScope,
)
from truenas_pynetif.address.get_ipaddresses import get_link_addresses
from truenas_pynetif.netlink._core import (
    NLMsgFlags,
    pack_nlattr,
    pack_nlmsg,
    recv_msgs,
)
from truenas_pynetif.netlink._exceptions import (
    AddressAlreadyExists,
    AddressDoesNotExist,
    NetlinkError,
)

__all__ = (
    "add_address",
    "remove_address",
    "replace_address",
    "flush_addresses",
    "send_address_msg",
    "parse_address_params",
)


def parse_address_params(
    address: str, name: str | None, index: int | None
) -> tuple[int, int, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse and validate address parameters.

    Returns:
        Tuple of (interface_index, address_family, address_object)
    """
    ifindex = resolve_index(name, index)

    try:
        addr_obj = ipaddress.ip_address(address)
    except ValueError as e:
        raise ValueError(f"Invalid IP address: {address}") from e

    if isinstance(addr_obj, ipaddress.IPv4Address):
        family = AddressFamily.INET
    else:
        family = AddressFamily.INET6

    return ifindex, family, addr_obj


def send_address_msg(
    sock: socket.socket,
    msg_type: int,
    nlmsg_flags: int,
    address: str,
    prefixlen: int,
    name: str | None,
    index: int | None,
    *,
    broadcast: str | None = None,
    set_broadcast: bool = True,
) -> None:
    """Send an address request and wait for the ACK."""
    ifindex, family, addr_obj = parse_address_params(address, name, index)
    addr_bytes = addr_obj.packed
    bcast_bytes = None

    if set_broadcast and isinstance(addr_obj, ipaddress.IPv4Address):
        # Calculate broadcast if not provided
        if broadcast is None:
            network = ipaddress.IPv4Network(f"{address}/{prefixlen}", strict=False)
            bcast_bytes = network.broadcast_address.packed
        else:
            bcast_bytes = ipaddress.IPv4Address(broadcast).packed

    # Build ifaddrmsg header
    ifaddrmsg = struct.pack("BBBBI", family, prefixlen, 0, 0, ifindex)

    # Build attributes
    attrs = b""
    attrs += pack_nlattr(IFAAttr.LOCAL, addr_bytes)
    attrs += pack_nlattr(IFAAttr.ADDRESS, addr_bytes)
    if bcast_bytes:
        attrs += pack_nlattr(IFAAttr.BROADCAST, bcast_bytes)

    # Send message
    msg = pack_nlmsg(msg_type, NLMsgFlags.REQUEST | NLMsgFlags.ACK | nlmsg_flags, ifaddrmsg + attrs)
    sock.send(msg)
    recv_msgs(sock)


def add_address(
    sock: socket.socket,
    address: str,
    prefixlen: int,
    name: str | None = None,
    *,
    index: int | None = None,
    broadcast: str | None = None,
) -> None:
    """Add an IP address to an interface.

    Args:
        sock: Netlink socket from netlink_route()
        address: IP address string (e.g., "192.168.1.10" or "2001:db8::1")
        prefixlen: Prefix length (e.g., 24 for /24)
        name: Interface name (mutually exclusive with index)
        index: Interface index (mutually exclusive with name)
        broadcast: Broadcast address for IPv4 (auto-calculated if None)
    """
    try:
        send_address_msg(
            sock,
            RTMType.NEWADDR,
            NLMsgFlags.CREATE | NLMsgFlags.EXCL,
            address,
            prefixlen,
            name,
            index,
            broadcast=broadcast,
        )
    except NetlinkError as e:
        if e.errno == errno.EEXIST:
            raise AddressAlreadyExists(address) from e
        raise


def remove_address(
    sock: socket.socket,
    address: str,
    prefixlen: int,
    name: str | None = None,
    *,
    index: int | None = None,
) -> None:
    """Remove an IP address from an interface.

    Args:
        sock: Netlink socket from netlink_route()
        address: IP address string (e.g., "192.168.1.10" or "2001:db8::1")
        prefixlen: Prefix length (e.g., 24 for /24)
        name: Interface name (mutually exclusive with index)
        index: Interface index (mutually exclusive with name)
    """
    try:
        send_address_msg(sock, RTMType.DELADDR, 0, address, prefixlen, name, index, set_broadcast=False)
    except NetlinkError as e:
        if e.errno == errno.EADDRNOTAVAIL:
            raise AddressDoesNotExist(address) from e
        raise


def replace_address(
    sock: socket.socket,
    address: str,
    prefixlen: int,
    name: str | None = None,
    *,
    index: int | None = None,
    broadcast: str | None = None,
) -> None:
    """Replace an IP address on an interface, resetting it to permanent.

    This is used to re-apply a static address configuration, clearing any
    valid_lft (valid lifetime) and preferred_lft (preferred lifetime) values
    that may have been set by DHCP or IPv6 SLAAC. After replacement, the
    address will have infinite lifetime (permanent).

    Args:
        sock: Netlink socket from netlink_route()
        address: IP address string (e.g., "192.168.1.10" or "2001:db8::1")
        prefixlen: Prefix length (e.g., 24 for /24)
        name: Interface name (mutually exclusive with index)
        index: Interface index (mutually exclusive with name)
        broadcast: Broadcast address for IPv4 (auto-calculated if None)
    """
    send_address_msg(sock, RTMType.NEWADDR, NLMsgFlags.REPLACE, address, prefixlen, name, index, broadcast=broadcast)


def flush_addresses(
    sock: socket.socket,
    name: str | None = None,
    *,
    index: int | None = None,
    family: int | None = None,
    scope: int = RTScope.UNIVERSE,
) -> None:
    """Remove addresses from an interface filtered by scope and optionally by family.

    Args:
        sock: Netlink socket from netlink_route()
        name: Interface name (mutually exclusive with index)
        index: Interface index (mutually exclusive with name)
        family: Optional address family to filter (AddressFamily.INET or AddressFamily.INET6)
        scope: Routing scope to filter (default: RTScope.UNIVERSE for global addresses, use RTScope.ALL for all scopes)
    """
    ifindex = resolve_index(name, index)

    # Get all addresses for the interface
    addresses = get_link_addresses(sock, index=ifindex)

    # Remove addresses matching scope and family filters
    for addr in addresses:
        if scope != RTScope.ALL and addr.scope != scope:
            continue
        if family is not None and addr.family != family:
            continue
        remove_address(sock, addr.address, addr.prefixlen, index=ifindex)
