"""Minimal reader for the classic libpcap file format.

Both byte orders are accepted, and both microsecond and nanosecond timestamp
resolutions. Every packet is returned with the link type of the file, so the
link-layer decoder knows how to strip the frame headers.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from .errors import PcapError

GLOBAL_HEADER_LEN = 24
RECORD_HEADER_LEN = 16

#: Largest captured length we accept in a record header. Anything bigger is
#: treated as corruption instead of an attempt to allocate the memory.
MAX_CAPTURED_LEN = 16 * 1024 * 1024

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229

SUPPORTED_LINKTYPES = frozenset(
    {
        LINKTYPE_ETHERNET,
        LINKTYPE_RAW,
        LINKTYPE_LINUX_SLL,
        LINKTYPE_IPV4,
        LINKTYPE_IPV6,
    }
)

# Magic bytes as they appear in the file -> (struct byte order, timestamp divisor).
_MAGIC: dict[bytes, tuple[str, int]] = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
}

_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


@dataclass(frozen=True)
class Packet:
    """One captured frame."""

    timestamp: float
    linktype: int
    data: bytes


def read_pcap(path: str | Path) -> list[Packet]:
    """Read every packet of ``path``. Raise :class:`PcapError` on any problem."""
    name = str(path)
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        raise PcapError(f"cannot read {name}: no such file") from None
    except IsADirectoryError:
        raise PcapError(f"cannot read {name}: it is a directory") from None
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise PcapError(f"cannot read {name}: {reason}") from None
    return parse_pcap(raw, name)


def parse_pcap(raw: bytes, name: str = "input") -> list[Packet]:
    """Parse the bytes of a classic pcap file."""
    if len(raw) < 4:
        raise PcapError(f"{name}: not a pcap file: only {len(raw)} bytes")
    magic = raw[:4]
    if magic == _PCAPNG_MAGIC:
        raise PcapError(
            f"{name}: this is a pcapng file, which is not supported; convert it to pcap"
        )
    if magic not in _MAGIC:
        raise PcapError(f"{name}: not a pcap file: unknown magic {magic.hex()}")
    endian, divisor = _MAGIC[magic]

    if len(raw) < GLOBAL_HEADER_LEN:
        raise PcapError(f"{name}: truncated pcap global header")

    linktype = struct.unpack_from(endian + "I", raw, 20)[0] & 0x0FFF_FFFF
    if linktype not in SUPPORTED_LINKTYPES:
        raise PcapError(
            f"{name}: unsupported link type {linktype}; supported: "
            + ", ".join(str(value) for value in sorted(SUPPORTED_LINKTYPES))
        )

    packets: list[Packet] = []
    offset = GLOBAL_HEADER_LEN
    index = 0
    while offset < len(raw):
        if offset + RECORD_HEADER_LEN > len(raw):
            raise PcapError(
                f"{name}: truncated pcap record header at offset {offset} (packet {index + 1})"
            )
        ts_sec, ts_frac, captured_len, _original_len = struct.unpack_from(
            endian + "IIII", raw, offset
        )
        offset += RECORD_HEADER_LEN
        if captured_len > MAX_CAPTURED_LEN:
            raise PcapError(f"{name}: corrupt packet {index + 1}: captured length is too big")
        if offset + captured_len > len(raw):
            available = len(raw) - offset
            raise PcapError(
                f"{name}: truncated packet {index + 1}: record says {captured_len} bytes, "
                f"only {available} bytes are present"
            )
        packets.append(
            Packet(
                timestamp=ts_sec + ts_frac / divisor,
                linktype=linktype,
                data=raw[offset : offset + captured_len],
            )
        )
        offset += captured_len
        index += 1
    return packets
