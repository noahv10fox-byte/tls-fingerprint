"""Readers for the classic libpcap format and for pcapng files.

Both byte orders of the classic format are accepted, and both microsecond and
nanosecond timestamp resolutions. The pcapng reader supports section headers,
interface description blocks and enhanced (or simple) packet blocks, so the
link type is taken per interface. Blocks it does not understand are skipped
with a warning instead of stopping the run.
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
_PCAPNG_BOM_LITTLE = b"\x4d\x3c\x2b\x1a"
_PCAPNG_BOM_BIG = b"\x1a\x2b\x3c\x4d"
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 1
_PCAPNG_SPB = 3
_PCAPNG_EPB = 6

#: pcapng option code of if_tsresol, in an interface description block.
_OPT_TSRESOL = 9


@dataclass(frozen=True)
class Packet:
    """One captured frame."""

    timestamp: float
    linktype: int
    data: bytes


@dataclass(frozen=True)
class Capture:
    """Every packet of a file, plus the warnings raised while reading it."""

    packets: list[Packet]
    warnings: tuple[str, ...] = ()


class _Warnings:
    """Ordered, de-duplicated warning messages."""

    def __init__(self) -> None:
        self.messages: list[str] = []
        self._seen: set[str] = set()

    def add(self, message: str) -> None:
        if message not in self._seen:
            self._seen.add(message)
            self.messages.append(message)


def read_capture(path: str | Path) -> Capture:
    """Read every packet of ``path``, in pcap or pcapng format."""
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
    return parse_capture(raw, name)


def read_pcap(path: str | Path) -> list[Packet]:
    """Read every packet of ``path``. Raise :class:`PcapError` on any problem."""
    return read_capture(path).packets


def parse_capture(raw: bytes, name: str = "input") -> Capture:
    """Parse the bytes of a pcap or pcapng file."""
    if len(raw) < 4:
        raise PcapError(f"{name}: not a capture file: only {len(raw)} bytes")
    if raw[:4] == _PCAPNG_MAGIC:
        return parse_pcapng(raw, name)
    return Capture(packets=parse_pcap(raw, name))


def parse_pcap(raw: bytes, name: str = "input") -> list[Packet]:
    """Parse the bytes of a classic pcap file."""
    if len(raw) < 4:
        raise PcapError(f"{name}: not a pcap file: only {len(raw)} bytes")
    magic = raw[:4]
    if magic == _PCAPNG_MAGIC:
        raise PcapError(f"{name}: this is a pcapng file; read it with read_capture")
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


@dataclass(frozen=True)
class _Interface:
    linktype: int
    snaplen: int
    divisor: float


def parse_pcapng(raw: bytes, name: str = "input") -> Capture:
    """Parse the bytes of a pcapng file.

    Section headers start a new section, interface description blocks define
    the link type of each interface, and enhanced packet blocks carry frames.
    Unknown blocks, unknown interfaces and unsupported link types become
    warnings; a corrupt or truncated block is an error.
    """
    warnings = _Warnings()
    packets: list[Packet] = []
    interfaces: list[_Interface] = []
    unknown: dict[int, int] = {}
    offset = 0
    endian: str | None = None

    while offset < len(raw):
        if offset + 12 > len(raw):
            raise PcapError(f"{name}: truncated pcapng block header at offset {offset}")

        if raw[offset : offset + 4] == _PCAPNG_MAGIC:
            bom = raw[offset + 8 : offset + 12]
            if bom == _PCAPNG_BOM_LITTLE:
                endian = "<"
            elif bom == _PCAPNG_BOM_BIG:
                endian = ">"
            else:
                raise PcapError(
                    f"{name}: pcapng section header at offset {offset} has no valid "
                    "byte-order magic"
                )
            block_type = _PCAPNG_SHB
        else:
            if endian is None:
                raise PcapError(f"{name}: pcapng file must start with a section header")
            block_type = struct.unpack_from(endian + "I", raw, offset)[0]

        total_len = struct.unpack_from(endian + "I", raw, offset + 4)[0]
        if total_len < 12 or total_len % 4:
            raise PcapError(f"{name}: invalid pcapng block length {total_len} at offset {offset}")
        if offset + total_len > len(raw):
            raise PcapError(
                f"{name}: truncated pcapng block at offset {offset}: block says "
                f"{total_len} bytes, only {len(raw) - offset} bytes are present"
            )
        trailer = struct.unpack_from(endian + "I", raw, offset + total_len - 4)[0]
        if trailer != total_len:
            raise PcapError(
                f"{name}: pcapng block at offset {offset} has mismatched lengths "
                f"({total_len} and {trailer})"
            )
        body = raw[offset + 8 : offset + total_len - 4]

        if block_type == _PCAPNG_SHB:
            interfaces = []
            _read_section_header(body, endian, name, offset, warnings)
        elif block_type == _PCAPNG_IDB:
            interfaces.append(_read_interface(body, endian))
        elif block_type == _PCAPNG_EPB:
            packet = _read_enhanced_packet(body, offset, interfaces, endian, name, warnings)
            if packet is not None:
                packets.append(packet)
        elif block_type == _PCAPNG_SPB:
            packet = _read_simple_packet(body, offset, interfaces, endian, name, warnings)
            if packet is not None:
                packets.append(packet)
        else:
            unknown[block_type] = unknown.get(block_type, 0) + 1

        offset += total_len

    for block_type in sorted(unknown):
        count = unknown[block_type]
        warnings.add(f"skipped {count} unrecognised pcapng block(s) of type 0x{block_type:08x}")
    return Capture(packets=packets, warnings=tuple(warnings.messages))


def _read_section_header(
    body: bytes, endian: str, name: str, offset: int, warnings: _Warnings
) -> None:
    if len(body) < 16:
        raise PcapError(f"{name}: truncated pcapng section header at offset {offset}")
    major, minor = struct.unpack_from(endian + "HH", body, 4)
    if major != 1:
        warnings.add(f"pcapng version {major}.{minor} is not known; reading it anyway")


def _read_interface(body: bytes, endian: str) -> _Interface:
    if len(body) < 8:
        raise PcapError("pcapng interface block is too short")
    linktype, _reserved, snaplen = struct.unpack_from(endian + "HHI", body, 0)
    options = _pcapng_options(body[8:], endian)
    return _Interface(linktype=linktype, snaplen=snaplen, divisor=_divisor(options))


def _divisor(options: dict[int, bytes]) -> float:
    value = options.get(_OPT_TSRESOL)
    if not value:
        return 1_000_000.0
    raw = value[0]
    if raw & 0x80:
        return float(2 ** (raw & 0x7F))
    return float(10**raw)


def _pcapng_options(body: bytes, endian: str) -> dict[int, bytes]:
    options: dict[int, bytes] = {}
    position = 0
    while position + 4 <= len(body):
        code, length = struct.unpack_from(endian + "HH", body, position)
        position += 4
        if code == 0:
            break
        if position + length > len(body):
            break
        options.setdefault(code, body[position : position + length])
        position += length + (-length % 4)
    return options


def _interface_packet(
    index: int,
    timestamp: float,
    data: bytes,
    interfaces: list[_Interface],
    warnings: _Warnings,
) -> Packet | None:
    if index >= len(interfaces):
        warnings.add(f"pcapng packet on undefined interface {index}; its packets are skipped")
        return None
    interface = interfaces[index]
    if interface.linktype not in SUPPORTED_LINKTYPES:
        warnings.add(
            f"pcapng interface {index} has unsupported link type {interface.linktype}; "
            "its packets are skipped"
        )
        return None
    return Packet(timestamp=timestamp, linktype=interface.linktype, data=data)


def _read_enhanced_packet(
    body: bytes,
    offset: int,
    interfaces: list[_Interface],
    endian: str,
    name: str,
    warnings: _Warnings,
) -> Packet | None:
    if len(body) < 20:
        raise PcapError(f"{name}: truncated pcapng packet block at offset {offset}")
    index, ts_high, ts_low, captured_len, _original_len = struct.unpack_from(
        endian + "IIIII", body, 0
    )
    if 20 + captured_len > len(body):
        raise PcapError(
            f"{name}: pcapng packet at offset {offset} says {captured_len} bytes, "
            f"only {len(body) - 20} bytes are present"
        )
    if index >= len(interfaces):
        return _interface_packet(index, 0.0, b"", interfaces, warnings)
    interface = interfaces[index]
    ticks = (ts_high << 32) | ts_low
    return _interface_packet(
        index, ticks / interface.divisor, body[20 : 20 + captured_len], interfaces, warnings
    )


def _read_simple_packet(
    body: bytes,
    offset: int,
    interfaces: list[_Interface],
    endian: str,
    name: str,
    warnings: _Warnings,
) -> Packet | None:
    if len(body) < 4:
        raise PcapError(f"{name}: truncated pcapng packet block at offset {offset}")
    original_len = struct.unpack_from(endian + "I", body, 0)[0]
    data = body[4:]
    if not interfaces:
        return _interface_packet(0, 0.0, b"", interfaces, warnings)
    snaplen = interfaces[0].snaplen
    limit = original_len if snaplen == 0 else min(original_len, snaplen)
    return _interface_packet(0, 0.0, data[: min(len(data), limit)], interfaces, warnings)
