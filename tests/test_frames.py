"""Link-layer and IP/TCP decoding."""

from __future__ import annotations

import struct

from pcap_builder import (
    CLIENT_IP,
    SERVER_IP,
    client_frame,
    ipv4_tcp_packet,
)
from tls_fingerprint import frames, pcap


def _packet(data: bytes, linktype: int = pcap.LINKTYPE_ETHERNET) -> pcap.Packet:
    return pcap.Packet(timestamp=0.0, linktype=linktype, data=data)


def test_ethernet_frame_is_decoded() -> None:
    segment = frames.decode(_packet(client_frame(b"\x16\x03\x01\x00")))
    assert segment is not None
    assert (segment.src_ip, segment.src_port) == (CLIENT_IP, 50000)
    assert (segment.dst_ip, segment.dst_port) == (SERVER_IP, 443)
    assert segment.seq == 1000
    assert segment.payload == b"\x16\x03\x01\x00"


def test_vlan_tag_is_skipped() -> None:
    frame = client_frame(b"hello")
    tagged = frame[:12] + b"\x81\x00\x00\x64" + frame[12:]
    segment = frames.decode(_packet(tagged))
    assert segment is not None
    assert segment.payload == b"hello"


def test_short_ethernet_frame_is_ignored() -> None:
    assert frames.decode(_packet(b"\x00" * 10)) is None


def test_non_ip_ethertype_is_ignored() -> None:
    frame = b"\x00" * 12 + b"\x08\x06" + b"\x00" * 40  # ARP
    assert frames.decode(_packet(frame)) is None


def test_truncated_vlan_tag_is_ignored() -> None:
    frame = b"\x00" * 12 + b"\x81\x00" + b"\x00" * 10
    assert frames.decode(_packet(frame)) is None


def test_linux_cooked_capture_is_decoded() -> None:
    ip_packet = ipv4_tcp_packet(
        src_ip=CLIENT_IP, dst_ip=SERVER_IP, src_port=1234, dst_port=443, seq=1, payload=b"abc"
    )
    cooked = b"\x00\x00\x00\x01\x00\x06" + b"\x00" * 8 + b"\x08\x00" + ip_packet
    segment = frames.decode(_packet(cooked, pcap.LINKTYPE_LINUX_SLL))
    assert segment is not None
    assert segment.payload == b"abc"


def test_cooked_capture_with_other_protocol_is_ignored() -> None:
    cooked = b"\x00" * 14 + b"\x08\x06" + b"\x00" * 40
    assert frames.decode(_packet(cooked, pcap.LINKTYPE_LINUX_SLL)) is None
    assert frames.decode(_packet(b"\x00" * 8, pcap.LINKTYPE_LINUX_SLL)) is None


def test_ipv6_frame_is_decoded() -> None:
    tcp = struct.pack("!HHIIBBHHH", 5555, 443, 7, 0, 5 << 4, 0x18, 4096, 0, 0) + b"tls"
    src = bytes.fromhex("20010db8" + "00" * 10 + "0001")
    dst = bytes.fromhex("20010db8" + "00" * 10 + "0002")
    ipv6 = struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + src + dst + tcp
    frame = b"\x00" * 12 + b"\x86\xdd" + ipv6
    segment = frames.decode(_packet(frame))
    assert segment is not None
    assert segment.src_ip == "2001:db8::1"
    assert segment.payload == b"tls"


def test_ipv6_with_extension_header_is_ignored() -> None:
    ipv6 = struct.pack("!IHBB", 6 << 28, 0, 0, 64) + b"\x00" * 32
    frame = b"\x00" * 12 + b"\x86\xdd" + ipv6
    assert frames.decode(_packet(frame)) is None


def test_ipv6_short_header_is_ignored() -> None:
    frame = b"\x00" * 12 + b"\x86\xdd" + b"\x60" + b"\x00" * 20
    assert frames.decode(_packet(frame)) is None


def test_udp_is_ignored() -> None:
    packet = bytearray(
        ipv4_tcp_packet(
            src_ip=CLIENT_IP, dst_ip=SERVER_IP, src_port=1, dst_port=2, seq=1, payload=b"x"
        )
    )
    packet[9] = 17  # UDP
    assert frames.decode(_packet(packet)) is None


def test_fragment_is_ignored() -> None:
    packet = bytearray(
        ipv4_tcp_packet(
            src_ip=CLIENT_IP, dst_ip=SERVER_IP, src_port=1, dst_port=2, seq=1, payload=b"x"
        )
    )
    packet[6:8] = b"\x20\x00"  # more fragments
    assert frames.decode(_packet(packet)) is None
    packet[6:8] = b"\x00\x10"  # fragment offset
    assert frames.decode(_packet(packet)) is None


def test_bad_ip_header_length_is_ignored() -> None:
    packet = bytearray(
        ipv4_tcp_packet(
            src_ip=CLIENT_IP, dst_ip=SERVER_IP, src_port=1, dst_port=2, seq=1, payload=b"x"
        )
    )
    packet[0] = 0x44  # IHL 4 words, too short
    assert frames.decode(_packet(packet)) is None
    assert frames.decode(_packet(b"")) is None
    assert frames.decode(_packet(b"\x30" + b"\x00" * 30)) is None


def test_short_ipv4_packet_is_ignored() -> None:
    assert frames.decode(_packet(b"\x45" + b"\x00" * 18)) is None


def test_segment_without_payload_is_ignored() -> None:
    assert frames.decode(_packet(client_frame(b""))) is None


def test_syn_without_payload_is_kept_by_decode_any() -> None:
    frame = client_frame(b"", seq=999, flags=0x02)
    assert frames.decode(_packet(frame)) is None
    segment = frames.decode_any(_packet(frame))
    assert segment is not None
    assert segment.flags & frames.TCP_SYN
    assert segment.payload == b""
    assert segment.timestamp == 0.0


def test_tcp_options_are_skipped() -> None:
    segment = frames.decode(_packet(client_frame(b"hello", tcp_options=b"\x01\x01\x08\x0a")))
    assert segment is not None
    assert segment.payload == b"hello"


def test_bad_tcp_header_length_is_ignored() -> None:
    packet = bytearray(
        ipv4_tcp_packet(
            src_ip=CLIENT_IP, dst_ip=SERVER_IP, src_port=1, dst_port=2, seq=1, payload=b"x"
        )
    )
    packet[20 + 12] = 0x10  # data offset 1 word
    assert frames.decode(_packet(packet)) is None


def test_unsupported_link_type_is_ignored() -> None:
    assert frames.decode(_packet(b"\x00" * 60, 147)) is None
