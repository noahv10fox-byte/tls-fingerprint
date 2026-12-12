"""TLS record and hello parsing."""

from __future__ import annotations

import pytest

from pcap_builder import (
    client_hello,
    ext_alpn,
    ext_point_formats,
    ext_raw,
    ext_signature_algorithms,
    ext_sni,
    ext_supported_groups,
    ext_supported_versions,
    server_hello,
    tls_record,
)
from tls_fingerprint import tls
from tls_fingerprint.errors import TlsParseError


def _hello(extensions: list[tuple[int, bytes]]) -> tls.ClientHello:
    parsed = tls.parse_handshake(client_hello(ciphers=[0x1301], extensions=extensions))
    assert isinstance(parsed, tls.ClientHello)
    return parsed


def test_client_hello_fields_are_parsed() -> None:
    chunk = client_hello(
        ciphers=[0x0A0A, 0x1301, 0x1302],
        extensions=[ext_sni("example.com"), ext_supported_versions([0x0304, 0x0303])],
        session_id=b"\x11" * 32,
    )
    hello = tls.parse_handshake(chunk)
    assert isinstance(hello, tls.ClientHello)
    assert hello.legacy_version == 0x0303
    assert hello.ciphers == (0x0A0A, 0x1301, 0x1302)
    assert hello.compression == (0,)
    assert hello.session_id == b"\x11" * 32
    assert hello.extension_types == (0, 43)
    assert hello.server_name() == "example.com"
    assert hello.negotiated_version() == 0x0304


def test_server_hello_fields_are_parsed() -> None:
    chunk = server_hello(cipher=0xC02F, extensions=[ext_supported_versions([0x0304])])
    hello = tls.parse_handshake(chunk)
    assert isinstance(hello, tls.ServerHello)
    assert hello.cipher == 0xC02F
    assert hello.compression == 0
    assert hello.extension_types == (43,)
    assert hello.negotiated_version() == 0x0304


def test_hello_without_extensions_is_accepted() -> None:
    body = b"\x03\x03" + b"\x22" * 32 + b"\x00" + b"\x00\x02" + b"\x13\x01" + b"\x01\x00"
    hello = tls.parse_client_hello(body)
    assert hello.extensions == ()
    assert hello.server_name() is None
    assert hello.alpn_protocols() == ()
    assert hello.signature_algorithms() == ()
    assert hello.supported_groups() == ()
    assert hello.point_formats() == ()
    assert hello.negotiated_version() == 0x0303


def test_missing_extension_returns_none() -> None:
    hello = _hello([ext_sni("example.com")])
    assert hello.extension_data(43) is None
    assert hello.supported_versions() == ()


def test_sni_without_host_name_is_ignored() -> None:
    # Only an unknown name type, so there is no host name to report.
    entry = b"\x07" + b"\x00\x05" + b"other"
    hello = _hello([ext_raw(0x0000, len(entry).to_bytes(2, "big") + entry)])
    assert hello.server_name() is None


def test_sni_with_empty_name_is_ignored() -> None:
    hello = _hello([ext_raw(0x0000, b"\x00\x03\x00\x00\x00")])
    assert hello.server_name() is None
    hello = _hello([ext_raw(0x0000, b"\x00\x01")])
    assert hello.server_name() is None
    hello = _hello([ext_raw(0x0000, b"")])
    assert hello.server_name() is None


def test_sni_with_broken_length_stops() -> None:
    hello = _hello([ext_raw(0x0000, b"\x00\x10\x00\x20\x00")])
    assert hello.server_name() is None


def test_sni_keeps_utf8_bytes() -> None:
    name = "exämple.com".encode()
    entry = b"\x00" + len(name).to_bytes(2, "big") + name
    hello = _hello([ext_raw(0x0000, len(entry).to_bytes(2, "big") + entry)])
    assert hello.server_name() == "exämple.com"


def test_alpn_values_are_parsed() -> None:
    hello = _hello([ext_alpn(["h2", "http/1.1"])])
    assert hello.alpn_protocols() == (b"h2", b"http/1.1")


def test_broken_alpn_stops_cleanly() -> None:
    hello = _hello([ext_raw(0x0010, b"\x00\x06\x02h2\x09ht")])
    assert hello.alpn_protocols() == (b"h2",)
    hello = _hello([ext_raw(0x0010, b"\x00")])
    assert hello.alpn_protocols() == ()


def test_supported_groups_and_point_formats() -> None:
    hello = _hello([ext_supported_groups([0x001D, 0x0017]), ext_point_formats([0, 1])])
    assert hello.supported_groups() == (0x001D, 0x0017)
    assert hello.point_formats() == (0, 1)


def test_truncated_point_formats_are_ignored() -> None:
    hello = _hello([ext_raw(0x000B, b"\x00")])
    assert hello.point_formats() == ()


def test_signature_algorithms_are_parsed() -> None:
    hello = _hello([ext_signature_algorithms([0x0403, 0x0804])])
    assert hello.signature_algorithms() == (0x0403, 0x0804)


def test_non_handshake_record_returns_none() -> None:
    assert tls.parse_handshake(tls_record(b"\x01", content_type=21)) is None


def test_incomplete_record_returns_none() -> None:
    chunk = client_hello(ciphers=[0x1301], extensions=[])
    assert tls.parse_handshake(chunk[:-4]) is None
    assert tls.parse_handshake(b"\x16\x03\x01\x00") is None
    assert tls.parse_handshake(chunk[:20]) is None


def test_handshake_across_two_records_is_joined() -> None:
    chunk = client_hello(ciphers=[0x1301, 0x1302], extensions=[ext_sni("example.com")])
    handshake = chunk[5:]
    first = tls_record(handshake[:10])
    second = tls_record(handshake[10:])
    hello = tls.parse_handshake(first + second)
    assert isinstance(hello, tls.ClientHello)
    assert hello.server_name() == "example.com"


def test_unknown_handshake_type_returns_none() -> None:
    body = b"\x00\x00\x00\x00"
    assert tls.parse_handshake(tls_record(b"\x00" + body)) is None


def test_oversized_handshake_returns_none() -> None:
    header = b"\x01" + (tls.MAX_HANDSHAKE_LEN + 1).to_bytes(3, "big")
    assert tls.parse_handshake(tls_record(header + b"\x00" * 10)) is None


def test_truncated_extension_raises() -> None:
    body = (
        b"\x03\x03"
        + b"\x22" * 32
        + b"\x00"
        + b"\x00\x02"
        + b"\x13\x01"
        + b"\x01\x00"
        + b"\x00\x04"
        + b"\x00\x00\x00\x10"
    )
    with pytest.raises(TlsParseError, match="truncated TLS extension"):
        tls.parse_client_hello(body)


def test_truncated_hello_raises() -> None:
    with pytest.raises(TlsParseError, match="truncated TLS handshake message"):
        tls.parse_client_hello(b"\x03\x03\x00")


def test_grease_detection() -> None:
    grease = [0x0A0A, 0x1A1A, 0x2A2A, 0x7A7A, 0xBABA, 0xFAFA]
    assert all(tls.is_grease(value) for value in grease)
    normal = [0x0000, 0x0A0B, 0x1301, 0x0B0A, 0x1A1B, 0xFFFF]
    assert not any(tls.is_grease(value) for value in normal)
