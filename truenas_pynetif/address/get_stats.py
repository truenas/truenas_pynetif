from __future__ import annotations

from dataclasses import fields
import socket
import struct

from truenas_pynetif.address.constants import AddressFamily, IFLAStatsAttr, RTMType
from truenas_pynetif.netlink import LinkStats
from truenas_pynetif.netlink._core import NLMsgFlags, pack_nlmsg, parse_attrs, recv_msgs

__all__ = ("get_link_stats", "parse_link_stats")

LINK_STATS_FIELDS = tuple(field.name for field in fields(LinkStats))


def parse_link_stats(data: bytes) -> LinkStats:
    """Parse a struct rtnl_link_stats64."""
    values = struct.unpack_from(f"{len(LINK_STATS_FIELDS)}Q", data)
    return LinkStats(**dict(zip(LINK_STATS_FIELDS, values)))


def get_link_stats(sock: socket.socket) -> dict[int, LinkStats]:
    """Get counters for all interfaces, keyed by ifindex."""
    ifstatsmsg = struct.pack("BxxxII", AddressFamily.UNSPEC, 0, 1 << (IFLAStatsAttr.LINK_64 - 1))
    msg = pack_nlmsg(RTMType.GETSTATS, NLMsgFlags.REQUEST | NLMsgFlags.DUMP, ifstatsmsg)
    sock.send(msg)

    stats: dict[int, LinkStats] = {}
    for msg_type, payload in recv_msgs(sock):
        if msg_type != RTMType.NEWSTATS:
            continue
        data = parse_attrs(payload, 12).get(IFLAStatsAttr.LINK_64)
        if data is None:
            continue
        stats[struct.unpack_from("I", payload, 4)[0]] = parse_link_stats(data)

    return stats
