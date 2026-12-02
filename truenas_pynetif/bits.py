from enum import IntEnum

from truenas_pynetif.address.constants import IFFlags as InterfaceFlags

__all__ = ("InterfaceFlags", "InterfaceLinkState", "NeighborDiscoveryFlags")


class InterfaceLinkState(IntEnum):
    LINK_STATE_UNKNOWN = 0
    LINK_STATE_DOWN = 1
    LINK_STATE_UP = 2


class NeighborDiscoveryFlags(IntEnum):
    PERFORMNUD = 0
    ACCEPT_RTADV = 0
    PREFER_SOURCE = 0
    IFDISABLED = 0
    DONT_SET_IFROUTE = 0
    AUTO_LINKLOCAL = 0
    NO_RADR = 0
    NO_PREFER_IFACE = 0
