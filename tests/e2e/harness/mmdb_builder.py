"""Pure-Python synthetic MaxMind DB v2 (`.mmdb`) binary encoder and structural verifier.

100% Python 3.12 stdlib, zero proprietary MaxMind data.
Encodes real IPv4/IPv6 binary search trees (record_size=24, ip_version=6, GeoIP2-City)
with MMDB v2 data section & `\\xab\\xcd\\xefMaxMind.com` metadata readable natively by
Rust `maxminddb 0.33` (`reader.lookup(ip)?.decode::<geoip2::City>()?`).
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MMDB_METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"


@dataclass(frozen=True)
class GeoIpCityEntry:
    cidr: str  # e.g. "198.51.100.42/32" or "198.51.100.4/32"
    country_iso: str
    country_name: str
    city_name: str
    time_zone: str
    latitude: float
    longitude: float
    accuracy_radius: int = 20

    def to_mmdb_record(self) -> dict[str, Any]:
        return {
            "country": {
                "iso_code": self.country_iso,
                "names": {"en": self.country_name},
            },
            "city": {
                "names": {"en": self.city_name},
            },
            "location": {
                "time_zone": self.time_zone,
                "latitude": float(self.latitude),
                "longitude": float(self.longitude),
                "accuracy_radius": _Uint16(self.accuracy_radius),
            },
        }


# Explicit integer type wrappers for exact MMDB wire types
class _Uint16(int):
    pass


class _Uint32(int):
    pass


class _Uint64(int):
    pass


def _encode_ctrl_and_size(type_num: int, size: int) -> bytes:
    """Encode MMDB control byte(s) + extended type byte + size payload bytes."""
    if type_num <= 7:
        base_type = type_num
        ext_byte = b""
    else:
        base_type = 0
        ext_byte = bytes([type_num - 7])

    if size < 29:
        ctrl = (base_type << 5) | size
        return bytes([ctrl]) + ext_byte
    if size < 285:
        ctrl = (base_type << 5) | 29
        return bytes([ctrl]) + ext_byte + bytes([size - 29])
    if size < 65821:
        ctrl = (base_type << 5) | 30
        return bytes([ctrl]) + ext_byte + struct.pack(">H", size - 285)
    ctrl = (base_type << 5) | 31
    rem = size - 65821
    return bytes([ctrl]) + ext_byte + bytes([(rem >> 16) & 0xFF, (rem >> 8) & 0xFF, rem & 0xFF])


def _encode_uint_bytes(val: int, max_bytes: int) -> bytes:
    if val < 0:
        raise ValueError(f"Unsigned integer cannot be negative: {val}")
    if val == 0:
        return b""
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if len(raw) > max_bytes:
        raise ValueError(f"Integer {val} exceeds {max_bytes} bytes")
    return raw


def encode_mmdb_value(value: Any) -> bytes:
    """Encode a Python value into MaxMind DB v2 data section wire bytes."""
    if isinstance(value, bool):
        # Type 14 (extended 7), size=1 for True, 0 for False, 0 payload bytes
        return _encode_ctrl_and_size(14, 1 if value else 0)
    if isinstance(value, _Uint16):
        raw = _encode_uint_bytes(int(value), 2)
        return _encode_ctrl_and_size(5, len(raw)) + raw
    if isinstance(value, _Uint32):
        raw = _encode_uint_bytes(int(value), 4)
        return _encode_ctrl_and_size(6, len(raw)) + raw
    if isinstance(value, _Uint64):
        raw = _encode_uint_bytes(int(value), 8)
        return _encode_ctrl_and_size(9, len(raw)) + raw
    if isinstance(value, int):
        # Default plain int -> uint32
        raw = _encode_uint_bytes(value, 4)
        return _encode_ctrl_and_size(6, len(raw)) + raw
    if isinstance(value, float):
        # Type 3 (double), size 8, IEEE 754 big-endian
        return _encode_ctrl_and_size(3, 8) + struct.pack(">d", value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_ctrl_and_size(2, len(raw)) + raw
    if isinstance(value, list):
        # Type 11 (array)
        out = bytearray(_encode_ctrl_and_size(11, len(value)))
        for item in value:
            out.extend(encode_mmdb_value(item))
        return bytes(out)
    if isinstance(value, dict):
        # Type 7 (map)
        items = list(value.items())
        out = bytearray(_encode_ctrl_and_size(7, len(items)))
        for k, v in items:
            out.extend(encode_mmdb_value(str(k)))
            out.extend(encode_mmdb_value(v))
        return bytes(out)
    raise TypeError(f"Unsupported MMDB value type: {type(value)!r}")


class _TrieNode:
    __slots__ = ("left", "right", "index")

    def __init__(self) -> None:
        # Each child is None (empty), _TrieNode (internal), or int (data_offset in data section)
        self.left: _TrieNode | int | None = None
        self.right: _TrieNode | int | None = None
        self.index: int = -1


def _cidr_to_ipv6_bits(cidr: str) -> list[int]:
    """Convert IPv4 or IPv6 CIDR into bit prefix in the 128-bit IPv6 MMDB search tree.

    Per MaxMind DB v2 spec, IPv4 addresses live under `::/96` (96 leading zero bits + 32 IPv4 bits).
    """
    net = ipaddress.ip_network(cidr, strict=False)
    if isinstance(net, ipaddress.IPv4Network):
        addr_int = int(net.network_address)
        prefix_len = net.prefixlen
        bits = [0] * 96
        for shift in range(31, 31 - prefix_len, -1):
            bits.append((addr_int >> shift) & 1)
        return bits
    addr_int = int(net.network_address)
    prefix_len = net.prefixlen
    return [(addr_int >> shift) & 1 for shift in range(127, 127 - prefix_len, -1)]


def build_synthetic_geoip_mmdb(
    dest_path: Path,
    entries: list[GeoIpCityEntry] | None = None,
    *,
    build_epoch: int = 1764720000,
) -> Path:
    """Build a valid synthetic MaxMind DB v2 `GeoIP2-City` file on disk."""
    if entries is None:
        entries = [
            GeoIpCityEntry(
                cidr="198.51.100.42/32",
                country_iso="GB",
                country_name="United Kingdom",
                city_name="London",
                time_zone="Europe/London",
                latitude=51.5074,
                longitude=-0.1278,
            ),
            GeoIpCityEntry(
                cidr="198.51.100.4/32",
                country_iso="US",
                country_name="United States",
                city_name="New York",
                time_zone="America/New_York",
                latitude=40.7128,
                longitude=-74.0060,
            ),
            GeoIpCityEntry(
                cidr="203.0.113.42/32",
                country_iso="US",
                country_name="United States",
                city_name="New York",
                time_zone="America/New_York",
                latitude=40.7128,
                longitude=-74.0060,
            ),
            GeoIpCityEntry(
                cidr="198.51.100.77/32",
                country_iso="DE",
                country_name="Germany",
                city_name="Berlin",
                time_zone="Europe/Berlin",
                latitude=52.5200,
                longitude=13.4050,
            ),
            GeoIpCityEntry(
                cidr="192.0.2.88/32",
                country_iso="JP",
                country_name="Japan",
                city_name="Tokyo",
                time_zone="Asia/Tokyo",
                latitude=35.6762,
                longitude=139.6503,
            ),
        ]

    # 1. Encode all records into data section, recording byte offset of each record.
    # Sort broadest prefix first (ascending bit length; Timsort is stable so later duplicate CIDRs win)
    # so more-specific CIDRs split existing leaf offsets while preserving inherited sibling records.
    data_section = bytearray()
    root = _TrieNode()

    indexed_entries = [(_cidr_to_ipv6_bits(entry.cidr), entry) for entry in entries]
    indexed_entries.sort(key=lambda item: len(item[0]))

    for bits, entry in indexed_entries:
        data_offset = len(data_section)
        data_section.extend(encode_mmdb_value(entry.to_mmdb_record()))
        if not bits:
            # ::/0 covers the entire 128-bit IPv6 (and ::/96 IPv4) space via both root children.
            root.left = data_offset
            root.right = data_offset
            continue
        node = root
        for b in bits[:-1]:
            if b == 0:
                if not isinstance(node.left, _TrieNode):
                    prev = node.left
                    new_node = _TrieNode()
                    if isinstance(prev, int):
                        new_node.left = prev
                        new_node.right = prev
                    node.left = new_node
                node = node.left
            else:
                if not isinstance(node.right, _TrieNode):
                    prev = node.right
                    new_node = _TrieNode()
                    if isinstance(prev, int):
                        new_node.left = prev
                        new_node.right = prev
                    node.right = new_node
                node = node.right
        last_bit = bits[-1]
        if last_bit == 0:
            node.left = data_offset
        else:
            node.right = data_offset

    # 2. Assign sequential node indices via BFS/DFS traversal.
    nodes: list[_TrieNode] = []

    def _collect(n: _TrieNode) -> None:
        n.index = len(nodes)
        nodes.append(n)
        if isinstance(n.left, _TrieNode):
            _collect(n.left)
        if isinstance(n.right, _TrieNode):
            _collect(n.right)

    _collect(root)
    node_count = len(nodes)
    if node_count + 16 + len(data_section) >= (1 << 24):
        raise ValueError("Synthetic MMDB exceeded 24-bit record limit")

    # 3. Serialize 24-bit search tree (6 bytes per node: 3B left + 3B right big-endian).
    tree_bytes = bytearray()

    def _rec_val(child: _TrieNode | int | None) -> int:
        if child is None:
            return node_count  # empty / not found
        if isinstance(child, _TrieNode):
            return child.index
        # Data pointer: node_count + 16 (separator) + data_offset
        return node_count + 16 + child

    for n in nodes:
        left_v = _rec_val(n.left)
        right_v = _rec_val(n.right)
        tree_bytes.extend(left_v.to_bytes(3, "big"))
        tree_bytes.extend(right_v.to_bytes(3, "big"))

    # 4. Encode Metadata map
    metadata = {
        "binary_format_major_version": _Uint16(2),
        "binary_format_minor_version": _Uint16(0),
        "build_epoch": _Uint64(build_epoch),
        "database_type": "GeoIP2-City",
        "description": {"en": "Synthetic Synthetic Camoufox E2E GeoIP2-City Fixture"},
        "ip_version": _Uint16(6),
        "languages": ["en"],
        "node_count": _Uint32(node_count),
        "record_size": _Uint16(24),
    }
    metadata_bytes = encode_mmdb_value(metadata)

    # 5. Assemble final MMDB: [Search Tree][16 zero bytes][Data Section][Marker][Metadata]
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    full = bytes(tree_bytes) + (b"\x00" * 16) + bytes(data_section) + MMDB_METADATA_MARKER + metadata_bytes
    dest_path.write_bytes(full)
    return dest_path


# ---------------------------------------------------------------------------
# Pure-Python MMDB v2 Structural Reader & Lookup Verifier (for self-tests)
# ---------------------------------------------------------------------------
def _decode_mmdb_at(buf: bytes, offset: int, data_base: int) -> tuple[Any, int]:
    ctrl = buf[offset]
    offset += 1
    type_num = ctrl >> 5
    size = ctrl & 0x1F

    if type_num == 1:
        # Pointer (not emitted by our builder, supported for completeness)
        ss = (size >> 3) & 0x03
        vv = size & 0x07
        if ss == 0:
            ptr = (vv << 8) | buf[offset]
            offset += 1
        elif ss == 1:
            ptr = ((vv << 16) | int.from_bytes(buf[offset : offset + 2], "big")) + 2048
            offset += 2
        elif ss == 2:
            ptr = ((vv << 24) | int.from_bytes(buf[offset : offset + 3], "big")) + 526336
            offset += 3
        else:
            ptr = int.from_bytes(buf[offset : offset + 4], "big")
            offset += 4
        val, _ = _decode_mmdb_at(buf, data_base + ptr, data_base)
        return val, offset

    if type_num == 0:
        type_num = buf[offset] + 7
        offset += 1

    if type_num != 14:
        if size == 29:
            size = 29 + buf[offset]
            offset += 1
        elif size == 30:
            size = 285 + int.from_bytes(buf[offset : offset + 2], "big")
            offset += 2
        elif size == 31:
            size = 65821 + int.from_bytes(buf[offset : offset + 3], "big")
            offset += 3

    if type_num == 2:  # UTF-8 string
        val = buf[offset : offset + size].decode("utf-8")
        return val, offset + size
    if type_num == 3:  # double
        val = struct.unpack(">d", buf[offset : offset + 8])[0]
        return val, offset + 8
    if type_num in (5, 6, 9, 10):  # uint16, uint32, uint64, uint128
        val = int.from_bytes(buf[offset : offset + size], "big") if size > 0 else 0
        return val, offset + size
    if type_num == 7:  # map
        result: dict[str, Any] = {}
        for _ in range(size):
            k, offset = _decode_mmdb_at(buf, offset, data_base)
            v, offset = _decode_mmdb_at(buf, offset, data_base)
            result[str(k)] = v
        return result, offset
    if type_num == 11:  # array
        arr = []
        for _ in range(size):
            v, offset = _decode_mmdb_at(buf, offset, data_base)
            arr.append(v)
        return arr, offset
    if type_num == 14:  # boolean
        return bool(size), offset
    raise ValueError(f"Unsupported MMDB type {type_num} at offset {offset}")


def parse_and_lookup_mmdb(mmdb_path: Path, ip_str: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Parse an `.mmdb` file from scratch and look up `ip_str`, returning `(metadata, record_or_None)`."""
    raw = mmdb_path.read_bytes()
    marker_idx = raw.rfind(MMDB_METADATA_MARKER)
    if marker_idx == -1:
        raise AssertionError(f"MMDB metadata marker not found in {mmdb_path}")
    meta_start = marker_idx + len(MMDB_METADATA_MARKER)
    metadata, _ = _decode_mmdb_at(raw, meta_start, meta_start)

    node_count = int(metadata["node_count"])
    record_size = int(metadata["record_size"])
    if record_size != 24:
        raise AssertionError(f"Unexpected record_size={record_size}")
    tree_size = node_count * 6
    separator = raw[tree_size : tree_size + 16]
    if separator != b"\x00" * 16:
        raise AssertionError("MMDB 16-byte zero data separator missing/corrupt")
    data_base = tree_size + 16

    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv4Address):
        addr_int = int(addr)
        bits = [0] * 96 + [(addr_int >> s) & 1 for s in range(31, -1, -1)]
    else:
        addr_int = int(addr)
        bits = [(addr_int >> s) & 1 for s in range(127, -1, -1)]

    node_idx = 0
    for b in bits:
        off = node_idx * 6 + (3 if b == 1 else 0)
        rec = int.from_bytes(raw[off : off + 3], "big")
        if rec == node_count:
            return metadata, None
        if rec > node_count:
            data_offset = rec - node_count - 16
            record, _ = _decode_mmdb_at(raw, data_base + data_offset, data_base)
            return metadata, record
        node_idx = rec
    return metadata, None
