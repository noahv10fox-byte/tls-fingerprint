"""Link-layer and IP/TCP decoding. One TCP segment with a payload is returned."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import pcap

_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_IPV6 = 0x86DD
_ETHERTYPE_VLAN = 0x8100
_ETHERTYPE_QINQ = 0x88A8
_IPPROTO_TCP = 6

TCP_SYN = 0x02
TCP_ACK = 0x10


@dataclass(frozen=True)
class Segment:
    """A TCP segment, with or without data."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    seq: int
    payload: bytes
    flags: int = 0
    timestamp: float = 0.0


def decode(packet: pcap.Packet) -> Segment | None:
    """Return the TCP segment of ``packet``, or ``None`` if it carries no TCP data."""
    segment = decode_any(packet)
    if segment is None or not segment.payload:
        return None
    return segment


def decode_any(packet: pcap.Packet) -> Segment | None:
    """Return the TCP segment of ``packet``, including segments without payload."""
    network = _strip_link_layer(packet.linktype, packet.data)
    if network is None:
        return None
    return _parse_ip(network, packet.timestamp)


def _strip_link_layer(linktype: int, frame: bytes) -> bytes | None:
    if linktype == pcap.LINKTYPE_ETHERNET:
        return _strip_ethernet(frame)
    if linktype in (pcap.LINKTYPE_RAW, pcap.LINKTYPE_IPV4, pcap.LINKTYPE_IPV6):
        return frame
    if linktype == pcap.LINKTYPE_LINUX_SLL:
        # 16-byte cooked header: protocol type at offset 14.
        if len(frame) < 16:
            return None
        ethertype = int.from_bytes(frame[14:16], "big")
        if ethertype in (_ETHERTYPE_IPV4, _ETHERTYPE_IPV6):
            return frame[16:]
        return None
    return None


def _strip_ethernet(frame: bytes) -> bytes | None:
    if len(frame) < 14:
        return None
    ethertype = int.from_bytes(frame[12:14], "big")
    offset = 14
    # Skip 802.1Q / 802.1ad tags.
    while ethertype in (_ETHERTYPE_VLAN, _ETHERTYPE_QINQ):
        if len(frame) < offset + 4:
            return None
        ethertype = int.from_bytes(frame[offset + 2 : offset + 4], "big")
        offset += 4
    if ethertype == _ETHERTYPE_IPV4:
        return frame[offset:]
    if ethertype == _ETHERTYPE_IPV6:
        return frame[offset:]
    return None


def _parse_ip(data: bytes, timestamp: float) -> Segment | None:
    if not data:
        return None
    version = data[0] >> 4
    if version == 4:
        return _parse_ipv4(data, timestamp)
    if version == 6:
        return _parse_ipv6(data, timestamp)
    return None


def _parse_ipv4(data: bytes, timestamp: float) -> Segment | None:
    if len(data) < 20:
        return None
    header_len = (data[0] & 0x0F) * 4
    if header_len < 20 or header_len > len(data):
        return None
    if data[9] != _IPPROTO_TCP:
        return None
    total_len = int.from_bytes(data[2:4], "big")
    flags_fragment = int.from_bytes(data[6:8], "big")
    # Fragmented packets are skipped: a handshake split over fragments is rare
    # and reassembly is out of scope.
    if flags_fragment & 0x1FFF or flags_fragment & 0x2000:
        return None
    if total_len and (total_len < header_len or total_len > len(data)):
        return None
    end = total_len if total_len else len(data)
    try:
        src_ip = str(ipaddress.IPv4Address(data[12:16]))
        dst_ip = str(ipaddress.IPv4Address(data[16:20]))
    except ipaddress.AddressValueError:  # pragma: no cover - 4 bytes are always valid
        return None
    return _parse_tcp(data[header_len:end], src_ip, dst_ip, timestamp)


def _parse_ipv6(data: bytes, timestamp: float) -> Segment | None:
    if len(data) < 40:
        return None
    if data[6] != _IPPROTO_TCP:
        # Extension headers are not walked; such packets are skipped.
        return None
    payload_len = int.from_bytes(data[4:6], "big")
    end = len(data) if payload_len == 0 else min(len(data), 40 + payload_len)
    try:
        src_ip = str(ipaddress.IPv6Address(data[8:24]))
        dst_ip = str(ipaddress.IPv6Address(data[24:40]))
    except ipaddress.AddressValueError:  # pragma: no cover - 16 bytes are always valid
        return None

    # Walk common IPv6 extension headers (RFC 8200). Fragmented packets are
    # skipped because reassembly is out of scope.
    next_header = data[6]
    offset = 40
    for _ in range(8):
        if next_header == _IPPROTO_TCP:
            break
        if next_header == 44:  # fragment header
            return None
        if next_header not in (0, 43, 60):  # hop-by-hop, routing, destination options
            return None
        if offset + 2 > end:
            return None
        next_header = data[offset]
        header_len = (data[offset + 1] + 1) * 8
        if header_len < 8 or offset + header_len > end:
            return None
        offset += header_len
    if next_header != _IPPROTO_TCP or offset > end:
        return None
    return _parse_tcp(data[offset:end], src_ip, dst_ip, timestamp)


def _parse_tcp(data: bytes, src_ip: str, dst_ip: str, timestamp: float) -> Segment | None:
    if len(data) < 20:
        return None
    src_port = int.from_bytes(data[0:2], "big")
    dst_port = int.from_bytes(data[2:4], "big")
    seq = int.from_bytes(data[4:8], "big")
    header_len = (data[12] >> 4) * 4
    if header_len < 20 or header_len > len(data):
        return None
    return Segment(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        payload=data[header_len:],
        flags=data[13],
        timestamp=timestamp,
    )
