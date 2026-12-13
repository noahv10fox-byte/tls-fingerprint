"""Capture file format handling: pcap byte orders, pcapng blocks, corruption."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from pcap_builder import build_all, pcap_file, pcapng_block, pcapng_file
from tls_fingerprint import frames, pcap
from tls_fingerprint.errors import PcapError

PCAPS = Path(__file__).parent / "pcaps"


def _section(*, endian: str = "<", major: int = 1, minor: int = 0) -> bytes:
    body = struct.pack(endian + "IHHq", 0x1A2B3C4D, major, minor, -1)
    return pcapng_block(0x0A0D0D0A, body, endian=endian)


def _interface(linktype: int = 1, *, endian: str = "<") -> bytes:
    return pcapng_block(1, struct.pack(endian + "HHI", linktype, 0, 65535), endian=endian)


def _epb(frame: bytes, interface: int = 0, *, endian: str = "<") -> bytes:
    body = struct.pack(endian + "IIIII", interface, 0, 1_000_000, len(frame), len(frame)) + frame
    return pcapng_block(6, body, endian=endian)


def test_little_endian_file_is_read() -> None:
    packets = pcap.read_pcap(PCAPS / "clienthello_sni.pcap")
    assert len(packets) == 1
    assert packets[0].linktype == pcap.LINKTYPE_ETHERNET
    assert packets[0].timestamp == pytest.approx(1_700_000_000)
    assert len(packets[0].data) == 306


def test_big_endian_file_is_read() -> None:
    little = pcap.read_pcap(PCAPS / "clienthello_sni.pcap")
    big = pcap.read_pcap(PCAPS / "big_endian.pcap")
    assert [packet.data for packet in big] == [packet.data for packet in little]


def test_nanosecond_magic_is_accepted() -> None:
    raw = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    raw += struct.pack(">IIII", 10, 500_000_000, 0, 0)
    packets = pcap.parse_pcap(raw)
    assert len(packets) == 1
    assert packets[0].timestamp == pytest.approx(10.5)


def test_pcapng_file_is_read() -> None:
    capture = pcap.read_capture(PCAPS / "pcapng_minimal.pcapng")
    assert len(capture.packets) == 1
    assert capture.packets[0].linktype == pcap.LINKTYPE_ETHERNET
    assert capture.packets[0].timestamp == pytest.approx(1_700_000_000)
    assert capture.warnings == ()
    assert frames.decode(capture.packets[0]) is not None


def test_parse_pcap_still_rejects_pcapng() -> None:
    with pytest.raises(PcapError, match="read it with read_capture"):
        pcap.parse_pcap(b"\x0a\x0d\x0d\x0a" + b"\x00" * 60)


def test_pcapng_interfaces_keep_their_link_types() -> None:
    client_frame = build_all()["clienthello_sni.pcap"]
    frame = pcap.parse_pcap(client_frame)[0].data
    raw = _section() + _interface(1) + _interface(pcap.LINKTYPE_LINUX_SLL)
    raw += _epb(frame) + _epb(frame, interface=1)
    capture = pcap.parse_pcapng(raw)
    assert [packet.linktype for packet in capture.packets] == [
        pcap.LINKTYPE_ETHERNET,
        pcap.LINKTYPE_LINUX_SLL,
    ]
    assert capture.warnings == ()


def test_pcapng_unsupported_interface_link_type_warns() -> None:
    raw = _section() + _interface(1) + _interface(147)
    raw += _epb(b"\x00" * 10, interface=1)
    capture = pcap.parse_pcapng(raw)
    assert capture.packets == []
    assert len(capture.warnings) == 1
    assert "unsupported link type 147" in capture.warnings[0]


def test_pcapng_unknown_interface_warns() -> None:
    raw = _section() + _interface() + _epb(b"\x00" * 10, interface=3)
    capture = pcap.parse_pcapng(raw)
    assert capture.packets == []
    assert "undefined interface 3" in capture.warnings[0]


def test_pcapng_unknown_block_is_skipped_with_a_warning() -> None:
    raw = _section() + pcapng_block(4, b"\x00" * 8) + pcapng_block(0x0BAD, b"\x00" * 4)
    capture = pcap.parse_pcapng(raw)
    assert capture.packets == []
    assert capture.warnings == (
        "skipped 1 unrecognised pcapng block(s) of type 0x00000004",
        "skipped 1 unrecognised pcapng block(s) of type 0x00000bad",
    )


def test_pcapng_simple_packet_block_is_read() -> None:
    frame = pcap.parse_pcap(build_all()["clienthello_sni.pcap"])[0].data
    raw = _section() + _interface() + pcapng_block(3, struct.pack("<I", len(frame)) + frame)
    capture = pcap.parse_pcapng(raw)
    assert len(capture.packets) == 1
    assert capture.packets[0].data == frame
    assert capture.packets[0].timestamp == 0.0


def test_pcapng_simple_packet_without_interface_warns() -> None:
    capture = pcap.parse_pcapng(_section() + pcapng_block(3, struct.pack("<I", 4)))
    assert capture.packets == []
    assert "undefined interface 0" in capture.warnings[0]


def test_pcapng_unknown_version_warns() -> None:
    capture = pcap.parse_pcapng(_section(major=2, minor=1))
    assert capture.warnings == ("pcapng version 2.1 is not known; reading it anyway",)


def test_pcapng_big_endian_is_read() -> None:
    raw = _section(endian=">") + _interface(endian=">") + _epb(b"\x00" * 12, endian=">")
    capture = pcap.parse_pcapng(raw)
    assert len(capture.packets) == 1
    assert capture.packets[0].data == b"\x00" * 12


def test_pcapng_timestamp_resolution_is_used() -> None:
    options = struct.pack("<HHB3x", 9, 1, 9)  # if_tsresol: 10^-9 seconds
    interface = pcapng_block(1, struct.pack("<HHI", 1, 0, 65535) + options)
    body = struct.pack("<IIIII", 0, 0, 2_500_000_000, 4, 4) + b"\x00" * 4
    capture = pcap.parse_pcapng(_section() + interface + pcapng_block(6, body))
    assert capture.packets[0].timestamp == pytest.approx(2.5)


def test_pcapng_without_section_header_is_rejected() -> None:
    with pytest.raises(PcapError, match="must start with a section header"):
        pcap.parse_pcapng(_interface())


def test_pcapng_bad_byte_order_magic_is_rejected() -> None:
    raw = pcapng_block(0x0A0D0D0A, b"\x00" * 16)
    with pytest.raises(PcapError, match="byte-order magic"):
        pcap.parse_pcapng(raw)


def test_pcapng_bad_block_length_is_rejected() -> None:
    raw = _section() + struct.pack("<II", 1, 9) + b"\x00" * 5
    with pytest.raises(PcapError, match="invalid pcapng block length 9"):
        pcap.parse_pcapng(raw)


def test_pcapng_mismatched_trailer_is_rejected() -> None:
    raw = bytearray(_section())
    raw[-4:] = struct.pack("<I", 32)
    with pytest.raises(PcapError, match="mismatched lengths"):
        pcap.parse_pcapng(bytes(raw))


def test_pcapng_truncated_block_is_rejected() -> None:
    raw = _section() + _interface() + _epb(b"\x00" * 20)
    with pytest.raises(PcapError, match="truncated pcapng block"):
        pcap.parse_pcapng(raw[:-4])


def test_pcapng_short_block_header_is_rejected() -> None:
    with pytest.raises(PcapError, match="truncated pcapng block header"):
        pcap.parse_pcapng(_section() + b"\x00" * 6)


def test_pcapng_truncated_section_header_is_rejected() -> None:
    raw = pcapng_block(0x0A0D0D0A, struct.pack("<I", 0x1A2B3C4D))
    with pytest.raises(PcapError, match="truncated pcapng section header"):
        pcap.parse_pcapng(raw)


def test_pcapng_short_interface_block_is_rejected() -> None:
    with pytest.raises(PcapError, match="interface block is too short"):
        pcap.parse_pcapng(_section() + pcapng_block(1, b"\x00" * 4))


def test_pcapng_truncated_packet_block_is_rejected() -> None:
    with pytest.raises(PcapError, match="truncated pcapng packet block"):
        pcap.parse_pcapng(_section() + _interface() + pcapng_block(6, b"\x00" * 4))


def test_pcapng_packet_longer_than_its_block_is_rejected() -> None:
    body = struct.pack("<IIIII", 0, 0, 0, 100, 100)
    with pytest.raises(PcapError, match="says 100 bytes"):
        pcap.parse_pcapng(_section() + _interface() + pcapng_block(6, body))


def test_unknown_magic_is_rejected() -> None:
    with pytest.raises(PcapError, match="unknown magic"):
        pcap.parse_pcap(b"GIF89a" + b"\x00" * 60)


def test_too_short_file_is_rejected() -> None:
    with pytest.raises(PcapError, match="only 2 bytes"):
        pcap.parse_pcap(b"\xa1\xb2")
    with pytest.raises(PcapError, match="not a capture file"):
        pcap.parse_capture(b"\xa1\xb2")


def test_truncated_global_header_is_rejected() -> None:
    with pytest.raises(PcapError, match="global header"):
        pcap.parse_pcap(b"\xa1\xb2\xc3\xd4" + b"\x00" * 10)


def test_truncated_record_header_is_rejected() -> None:
    raw = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"\x00" * 8
    with pytest.raises(PcapError, match="record header"):
        pcap.parse_pcap(raw)


def test_truncated_record_body_is_rejected() -> None:
    with pytest.raises(PcapError, match="truncated packet 1"):
        pcap.read_pcap(PCAPS / "truncated.pcap")


def test_absurd_captured_length_is_rejected() -> None:
    raw = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    raw += struct.pack("<IIII", 1, 0, pcap.MAX_CAPTURED_LEN + 1, 0)
    with pytest.raises(PcapError, match="too big"):
        pcap.parse_pcap(raw)


def test_unsupported_link_type_is_rejected() -> None:
    raw = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
    with pytest.raises(PcapError, match="unsupported link type 127"):
        pcap.parse_pcap(raw)


def test_empty_file_is_rejected() -> None:
    with pytest.raises(PcapError, match="not a capture file"):
        pcap.read_pcap(PCAPS / "empty.pcap")


def test_missing_file_reports_a_clear_error() -> None:
    with pytest.raises(PcapError, match="no such file"):
        pcap.read_pcap(PCAPS / "does-not-exist.pcap")


def test_empty_capture_has_no_packets() -> None:
    assert pcap.parse_pcap(build_all()["clienthello_sni.pcap"][:24]) == []


def test_raw_ip_link_type_is_decoded() -> None:
    frame = build_all()["clienthello_sni.pcap"]
    packets = pcap.parse_pcap(frame)
    ethernet = packets[0].data
    raw_ip = ethernet[14:]
    pcap_bytes = pcap_file([raw_ip], linktype=pcap.LINKTYPE_RAW)
    raw_packets = pcap.parse_pcap(pcap_bytes)
    assert raw_packets[0].linktype == pcap.LINKTYPE_RAW
    assert frames.decode(raw_packets[0]) is not None


def test_generated_pcapng_round_trips() -> None:
    frames_ = [b"\x00" * 14, b"\x00" * 18]
    capture = pcap.parse_pcapng(pcapng_file(frames_))
    assert [packet.data for packet in capture.packets] == frames_
