from __future__ import annotations

from collections.abc import Iterable

from truenas_pynetif.ethtool.constants import (
    EthtoolABitset,
    EthtoolABitsetBit,
    EthtoolABitsetBits,
    EthtoolAHeader,
    EthtoolAStatsGrp,
    EthtoolAString,
    EthtoolAStrings,
    EthtoolAStringset,
    EthtoolAStringsets,
)
from truenas_pynetif.netlink._core import (
    iter_attrs,
    pack_nlattr,
    pack_nlattr_nested,
    pack_nlattr_str,
    pack_nlattr_u32,
    parse_attrs,
    unpack_str,
    unpack_u32,
    unpack_u64,
)

__all__ = (
    "make_header",
    "pack_compact_bitset",
    "parse_bitset",
    "parse_stats_group",
    "parse_stringsets",
)


def make_header(ifname: str, flags: int = 0, attr_type: int = EthtoolAHeader.HEADER) -> bytes:
    name_attr = pack_nlattr_str(EthtoolAHeader.DEV_NAME, ifname)
    if flags:
        name_attr += pack_nlattr_u32(EthtoolAHeader.FLAGS, flags)
    return pack_nlattr_nested(attr_type, name_attr)


def pack_compact_bitset(value_bits: Iterable[int], mask_bits: Iterable[int], size: int) -> bytes:
    byte_count = ((size + 31) // 32) * 4  # kernel requires u32-word-aligned VALUE/MASK
    value_bytes = bytearray(byte_count)
    mask_bytes = bytearray(byte_count)
    for bit in value_bits:
        value_bytes[bit // 8] |= 1 << (bit % 8)
    for bit in mask_bits:
        mask_bytes[bit // 8] |= 1 << (bit % 8)
    result = pack_nlattr_u32(EthtoolABitset.SIZE, size)
    result += pack_nlattr(EthtoolABitset.VALUE, bytes(value_bytes))
    result += pack_nlattr(EthtoolABitset.MASK, bytes(mask_bytes))
    return result


def parse_bitset(data: bytes) -> tuple[int, set[int], set[int]]:
    attrs = parse_attrs(data)
    size = 0
    if EthtoolABitset.SIZE in attrs:
        size = unpack_u32(attrs[EthtoolABitset.SIZE])
    value_bits: set[int] = set()
    mask_bits: set[int] = set()
    if EthtoolABitset.VALUE in attrs:
        value_data = attrs[EthtoolABitset.VALUE]
        for byte_idx, byte_val in enumerate(value_data):
            for bit in range(8):
                if byte_val & (1 << bit):
                    value_bits.add(byte_idx * 8 + bit)
    if EthtoolABitset.MASK in attrs:
        mask_data = attrs[EthtoolABitset.MASK]
        for byte_idx, byte_val in enumerate(mask_data):
            for bit in range(8):
                if byte_val & (1 << bit):
                    mask_bits.add(byte_idx * 8 + bit)
    if EthtoolABitset.BITS in attrs:
        for attr_type, bit_data in iter_attrs(attrs[EthtoolABitset.BITS]):
            if attr_type == EthtoolABitsetBits.BIT:
                bit_attrs = parse_attrs(bit_data)
                bit_index = None
                bit_value = True
                if EthtoolABitsetBit.INDEX in bit_attrs:
                    bit_index = unpack_u32(bit_attrs[EthtoolABitsetBit.INDEX])
                if EthtoolABitsetBit.VALUE in bit_attrs:
                    val_data = bit_attrs[EthtoolABitsetBit.VALUE]
                    if len(val_data) > 0:
                        bit_value = val_data[0] != 0
                if bit_index is not None and bit_value:
                    value_bits.add(bit_index)
                if bit_index is not None:
                    mask_bits.add(bit_index)
    return size, value_bits, mask_bits


def parse_stats_group(data: bytes) -> dict[int, int]:
    """Parse the counters of an ETHTOOL_A_STATS_GRP attribute."""
    stats: dict[int, int] = {}
    for attr_type, attr_data in iter_attrs(data):
        if attr_type == EthtoolAStatsGrp.STAT:
            for stat, value in iter_attrs(attr_data):
                stats[stat] = unpack_u64(value)
    return stats


def parse_stringsets(data: bytes, names: dict[int, str]) -> None:
    for attr_type, attr_data in iter_attrs(data):
        if attr_type == EthtoolAStringsets.STRINGSET:
            parse_stringset(attr_data, names)


def parse_stringset(data: bytes, names: dict[int, str]) -> None:
    attrs = parse_attrs(data)
    if EthtoolAStringset.STRINGS in attrs:
        parse_strings(attrs[EthtoolAStringset.STRINGS], names)


def parse_strings(data: bytes, names: dict[int, str]) -> None:
    for attr_type, attr_data in iter_attrs(data):
        if attr_type == EthtoolAStrings.STRING:
            string_attrs = parse_attrs(attr_data)
            if EthtoolAString.INDEX in string_attrs and EthtoolAString.VALUE in string_attrs:
                idx = unpack_u32(string_attrs[EthtoolAString.INDEX])
                val = unpack_str(string_attrs[EthtoolAString.VALUE])
                names[idx] = val
