"""pcap file format handling: byte orders, link types, corruption."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from pcap_builder import build_all, pcap_file
from tls_fingerprint import frames, pcap
from tls_fingerprint.errors import PcapError

PCAPS = Path(__file__).parent / "pcaps"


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


def test_pcapng_is_rejected() -> None:
    with pytest.raises(PcapError, match="pcapng"):
        pcap.parse_pcap(b"\x0a\x0d\x0d\x0a" + b"\x00" * 60)


def test_unknown_magic_is_rejected() -> None:
    with pytest.raises(PcapError, match="unknown magic"):
        pcap.parse_pcap(b"GIF89a" + b"\x00" * 60)


def test_too_short_file_is_rejected() -> None:
    with pytest.raises(PcapError, match="only 2 bytes"):
        pcap.parse_pcap(b"\xa1\xb2")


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
    with pytest.raises(PcapError, match="not a pcap file"):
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
