from __future__ import annotations

from contextvars import ContextVar
import threading
from types import MappingProxyType

from truenas_pynetif.ethtool.constants import EthSS
from truenas_pynetif.ethtool.netlink import EthtoolNetlink
from truenas_pynetif.netlink import NetlinkError

__all__ = ("close_ethtool", "get_ethtool")

_link_mode_names: MappingProxyType[int, str] | None = None
_feature_names: MappingProxyType[int, str] | None = None
_cache_init_lock = threading.Lock()
_ethtool_ctx: ContextVar[EthtoolNetlink | None] = ContextVar("ethtool", default=None)


def ensure_global_caches() -> tuple[MappingProxyType[int, str], MappingProxyType[int, str]]:
    global _link_mode_names, _feature_names
    if _link_mode_names is not None and _feature_names is not None:
        return _link_mode_names, _feature_names
    with _cache_init_lock:
        if _link_mode_names is not None and _feature_names is not None:
            return _link_mode_names, _feature_names
        with EthtoolNetlink() as eth:
            _link_mode_names = MappingProxyType(eth.query_string_set(EthSS.LINK_MODES))
            _feature_names = MappingProxyType(eth.query_string_set(EthSS.FEATURES))
        return _link_mode_names, _feature_names


def get_ethtool() -> EthtoolNetlink:
    eth = _ethtool_ctx.get()
    needs_reconnect = False
    if eth is None:
        needs_reconnect = True
    elif eth._sock is None:
        needs_reconnect = True
    else:
        try:
            if eth._sock.fileno() == -1:
                needs_reconnect = True
        except OSError:
            needs_reconnect = True
    if needs_reconnect:
        if eth is not None:
            try:
                eth.close()
            except OSError:
                pass
        link_modes, features = ensure_global_caches()
        eth = EthtoolNetlink()
        eth.connect()
        eth._link_mode_names = link_modes
        eth._feature_names = features
        _ethtool_ctx.set(eth)
    if eth is None:
        raise NetlinkError("Socket not available")
    return eth


def close_ethtool() -> None:
    eth = _ethtool_ctx.get()
    if eth is not None:
        eth.close()
        _ethtool_ctx.set(None)
