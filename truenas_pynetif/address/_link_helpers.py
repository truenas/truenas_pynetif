import socket
import struct

from truenas_pynetif.address.constants import (
    AddressFamily,
    IFLAAttr,
    IFLAInfoAttr,
    RTMType,
)
from truenas_pynetif.netlink import DeviceNotFound, LinkInfo
from truenas_pynetif.netlink._core import (
    NLMsgFlags,
    pack_nlattr_nested,
    pack_nlattr_str,
    pack_nlattr_u32,
    pack_nlmsg,
    recv_msgs,
)

__all__ = (
    "add_member",
    "create_link",
    "get_members",
    "rem_member",
    "resolve_index",
    "send_link_msg",
    "set_link_flags",
    "set_link_info",
)


def resolve_index(name: str | None = None, index: int | None = None) -> int:
    """Resolve interface name to index, or return index if provided.

    Args:
        name: Interface name (mutually exclusive with index)
        index: Interface index (mutually exclusive with name)

    Returns:
        Interface index

    Raises:
        ValueError: If neither name nor index is provided
        DeviceNotFound: If the named interface does not exist
    """
    if index is not None:
        return index
    if name is None:
        raise ValueError("Either name or index must be provided")
    try:
        return socket.if_nametoindex(name)
    except OSError:
        raise DeviceNotFound(f"No such device: {name}")


def send_link_msg(
    sock: socket.socket,
    msg_type: int,
    index: int,
    attrs: bytes = b"",
    *,
    flags: int = 0,
    change: int = 0,
    nlmsg_flags: int = 0,
) -> None:
    """Send a link request and wait for the ACK."""
    # ifinfomsg: family(1) + pad(1) + type(2) + index(4) + flags(4) + change(4)
    ifinfomsg = struct.pack("BxHiII", AddressFamily.UNSPEC, 0, index, flags, change)
    msg = pack_nlmsg(msg_type, NLMsgFlags.REQUEST | NLMsgFlags.ACK | nlmsg_flags, ifinfomsg + attrs)
    sock.send(msg)
    recv_msgs(sock)


def set_link_info(sock: socket.socket, index: int, kind: str, info_data: bytes) -> None:
    """Set the IFLA_LINKINFO data of an interface."""
    linkinfo = pack_nlattr_str(IFLAInfoAttr.KIND, kind)
    linkinfo += pack_nlattr_nested(IFLAInfoAttr.DATA, info_data)
    send_link_msg(sock, RTMType.NEWLINK, index, pack_nlattr_nested(IFLAAttr.LINKINFO, linkinfo))


def add_member(
    sock: socket.socket,
    name: str | None,
    index: int | None,
    master: str | None,
    master_index: int | None,
) -> None:
    """Attach an interface to a bond or bridge."""
    index = resolve_index(name, index)
    master_index = resolve_index(master, master_index)
    send_link_msg(sock, RTMType.NEWLINK, index, pack_nlattr_u32(IFLAAttr.MASTER, master_index))


def rem_member(sock: socket.socket, name: str | None, index: int | None) -> None:
    """Detach an interface from its bond or bridge."""
    index = resolve_index(name, index)
    send_link_msg(sock, RTMType.NEWLINK, index, pack_nlattr_u32(IFLAAttr.MASTER, 0))


def get_members(links: dict[str, LinkInfo], name: str | None, index: int | None) -> tuple[tuple[str, int], ...]:
    """Get the (name, index) of each member of a bond or bridge."""
    master_index = resolve_index(name, index)
    return tuple((ifname, info.index) for ifname, info in links.items() if info.master == master_index)


def create_link(
    sock: socket.socket,
    name: str,
    kind: str,
    *,
    info_data: bytes = b"",
    extra_attrs: bytes = b"",
) -> None:
    """Create a virtual interface via RTM_NEWLINK."""
    # Build IFLA_LINKINFO nested attribute
    linkinfo_attrs = pack_nlattr_str(IFLAInfoAttr.KIND, kind)
    if info_data:
        linkinfo_attrs += pack_nlattr_nested(IFLAInfoAttr.DATA, info_data)

    attrs = pack_nlattr_str(IFLAAttr.IFNAME, name)
    attrs += extra_attrs
    attrs += pack_nlattr_nested(IFLAAttr.LINKINFO, linkinfo_attrs)

    send_link_msg(sock, RTMType.NEWLINK, 0, attrs, nlmsg_flags=NLMsgFlags.EXCL | NLMsgFlags.CREATE)


def set_link_flags(
    sock: socket.socket,
    flags: int,
    change: int,
    *,
    name: str | None = None,
    index: int | None = None,
) -> None:
    """Set interface flags via RTM_NEWLINK."""
    index = resolve_index(name, index)
    send_link_msg(sock, RTMType.NEWLINK, index, flags=flags, change=change)
