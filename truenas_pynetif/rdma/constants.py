from __future__ import annotations

from enum import IntEnum

__all__ = (
    "NETLINK_RDMA",
    "NLDevAttr",
    "NLDevCmd",
    "RDMA_NL_NLDEV",
)

NETLINK_RDMA = 20
RDMA_NL_NLDEV = 5


# include/uapi/rdma/rdma_netlink.h
class NLDevCmd(IntEnum):
    GET = (RDMA_NL_NLDEV << 10) + 1
    PORT_GET = (RDMA_NL_NLDEV << 10) + 5


class NLDevAttr(IntEnum):
    DEV_INDEX = 1
    DEV_NAME = 2
    PORT_INDEX = 3
    NDEV_NAME = 51
