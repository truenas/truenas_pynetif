from __future__ import annotations

from contextvars import ContextVar
from functools import cache
from types import MappingProxyType

from truenas_pynetif.ethtool.constants import EthSS
from truenas_pynetif.ethtool.netlink import EthtoolNetlink

__all__ = ("close_ethtool", "get_ethtool")

ETHTOOL_CTX: ContextVar[EthtoolNetlink | None] = ContextVar("ethtool", default=None)


@cache
def ensure_global_caches() -> tuple[MappingProxyType[int, str], MappingProxyType[int, str]]:
    """Return the names of the link modes and of the features.

    The kernel code holds these names. They change only with a new kernel, so query them one time.
    """
    with EthtoolNetlink() as eth:
        link_mode_names = MappingProxyType(eth.query_string_set(EthSS.LINK_MODES))
        feature_names = MappingProxyType(eth.query_string_set(EthSS.FEATURES))
    return link_mode_names, feature_names


def get_ethtool() -> EthtoolNetlink:
    eth = ETHTOOL_CTX.get()
    if eth is None or eth._sock is None or eth._sock.fileno() == -1:
        link_modes, features = ensure_global_caches()
        eth = EthtoolNetlink()
        eth.connect()
        eth._link_mode_names = link_modes
        eth._feature_names = features
        ETHTOOL_CTX.set(eth)
    return eth


def close_ethtool() -> None:
    eth = ETHTOOL_CTX.get()
    if eth is not None:
        eth.close()
        ETHTOOL_CTX.set(None)
