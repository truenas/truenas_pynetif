from __future__ import annotations

import socket
import struct
from contextlib import AbstractContextManager

from truenas_pynetif.netlink._core import (
    NLMsgFlags,
    netlink_socket,
    pack_nlattr_u32,
    pack_nlmsg,
    parse_attrs,
    recv_msgs,
    unpack_str,
)
from truenas_pynetif.netlink._exceptions import NetlinkError
from truenas_pynetif.netlink.dataclass_types import RDMALinkInfo
from truenas_pynetif.rdma.constants import NETLINK_RDMA, NLDevAttr, NLDevCmd

__all__ = (
    "get_rdma_links",
    "netlink_rdma",
)


def netlink_rdma() -> AbstractContextManager[socket.socket]:
    """Context manager for a NETLINK_RDMA socket."""
    return netlink_socket(NETLINK_RDMA)


def _request(sock: socket.socket, cmd: int, flags: int, attrs: bytes = b"") -> list[dict[int, bytes]]:
    sock.send(pack_nlmsg(cmd, NLMsgFlags.REQUEST | flags, attrs))
    return [parse_attrs(payload) for _, payload in recv_msgs(sock)]


def _query_rdma_links(sock: socket.socket) -> list[RDMALinkInfo]:
    links: list[RDMALinkInfo] = []
    for dev in _request(sock, NLDevCmd.GET, NLMsgFlags.DUMP):
        name = unpack_str(dev[NLDevAttr.DEV_NAME])
        # A device reply carries its port count in PORT_INDEX
        port_count = struct.unpack("I", dev[NLDevAttr.PORT_INDEX])[0]
        dev_index = struct.unpack("I", dev[NLDevAttr.DEV_INDEX])[0]
        for port_index in range(1, port_count + 1):
            attrs = pack_nlattr_u32(NLDevAttr.DEV_INDEX, dev_index)
            attrs += pack_nlattr_u32(NLDevAttr.PORT_INDEX, port_index)
            # Not a dump since a dump hides port query errors
            for port in _request(sock, NLDevCmd.PORT_GET, NLMsgFlags.ACK, attrs):
                if NLDevAttr.NDEV_NAME in port:
                    netdev = unpack_str(port[NLDevAttr.NDEV_NAME])
                    links.append(RDMALinkInfo(rdma=name, netdev=netdev))
    return links


def get_rdma_links(sock: socket.socket) -> list[RDMALinkInfo]:
    """Get every RDMA port that has a network interface."""
    try:
        return _query_rdma_links(sock)
    except NetlinkError:
        # Edge case. A link can be removed during the query. Try again one time.
        return _query_rdma_links(sock)
