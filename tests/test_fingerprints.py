"""JA3, JA3S and JA4 values, including the official JA4 example."""

from __future__ import annotations

import hashlib
from pathlib import Path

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
    standard_ciphers,
    standard_client_hello,
    standard_server_hello,
)
from tls_fingerprint import fingerprints, tls
from tls_fingerprint.flows import analyse_pcap

PCAPS = Path(__file__).parent / "pcaps"


def _client(
    extensions: list[tuple[int, bytes]], ciphers: list[int] | None = None
) -> tls.ClientHello:
    hello = tls.parse_handshake(
        client_hello(ciphers=[0x1301] if ciphers is None else ciphers, extensions=extensions)
    )
    assert isinstance(hello, tls.ClientHello)
    return hello


def _standard() -> tls.ClientHello:
    hello = tls.parse_handshake(standard_client_hello())
    assert isinstance(hello, tls.ClientHello)
    return hello


STANDARD_JA3_STRING = (
    "771-4865,4866,4867,49195,49199,49196,49200,52393,52392,49171,49172,156,157,47,53"
    "-0,10,11,13,16,23,35,43,51,65281-29,23,24-0"
)
STANDARD_JA3 = "e0cbeb7cfa2cd2806d3d1f9e8f99b7a5"
STANDARD_JA4 = "t13d1510h2_8daaf6152771_42e4ae2b70ac"
NO_SNI_JA3 = "673c7fe6e0231be57eebb056357b0db7"
NO_SNI_JA4 = "t12i080600_b30f17e221cf_81bce955738a"
SERVER_JA3S_STRING = "771-4865-43,51"
SERVER_JA3S = "fe475b69302a615dc799ca14fbee4f37"


def test_ja3_string_of_the_corpus_hello() -> None:
    assert fingerprints.ja3_string(_standard()) == STANDARD_JA3_STRING


def test_ja3_hash_is_md5_of_the_string() -> None:
    assert hashlib.md5(STANDARD_JA3_STRING.encode()).hexdigest() == STANDARD_JA3
    assert fingerprints.ja3(_standard()) == STANDARD_JA3


def test_ja4_of_the_corpus_hello() -> None:
    assert fingerprints.ja4(_standard()) == STANDARD_JA4


def test_ja3s_string_and_hash() -> None:
    hello = tls.parse_handshake(standard_server_hello())
    assert isinstance(hello, tls.ServerHello)
    assert fingerprints.ja3s_string(hello) == SERVER_JA3S_STRING
    assert fingerprints.ja3s(hello) == SERVER_JA3S


def test_official_ja4_example_from_the_spec() -> None:
    """Vector from FoxIO-LLC/ja4 technical_details/JA4.md."""
    ciphers = [
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]
    order = [
        0x001B,
        0x0000,
        0x0033,
        0x0010,
        0x4469,
        0x0017,
        0x002D,
        0x000D,
        0x0005,
        0x0023,
        0x0012,
        0x002B,
        0xFF01,
        0x000B,
        0x000A,
        0x0015,
    ]
    bodies = {
        0x0000: ext_sni("example.com")[1],
        0x0010: ext_alpn(["h2"])[1],
        0x002B: ext_supported_versions([0x0304, 0x0303])[1],
        0x000D: ext_signature_algorithms(
            [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
        )[1],
        0x000A: ext_supported_groups([0x001D, 0x0017])[1],
        0x000B: ext_point_formats([0])[1],
    }
    hello = _client([(ext, bodies.get(ext, b"")) for ext in order], ciphers)
    assert fingerprints.ja4(hello) == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_grease_values_change_no_fingerprint() -> None:
    plain = _client(
        [
            ext_sni("example.com"),
            ext_supported_groups([0x001D]),
            ext_signature_algorithms([0x0403]),
        ],
        [0x1301],
    )
    greased = _client(
        [
            ext_raw(0x1A1A),
            ext_sni("example.com"),
            ext_supported_groups([0x2A2A, 0x001D]),
            ext_signature_algorithms([0x0A0A, 0x0403]),
            ext_raw(0xFAFA),
        ],
        [0x0A0A, 0x1301, 0x5A5A],
    )
    assert fingerprints.ja3(plain) == fingerprints.ja3(greased)
    assert fingerprints.ja4_a(plain) == fingerprints.ja4_a(greased)
    assert fingerprints.ja4_b(plain) == fingerprints.ja4_b(greased)
    assert fingerprints.ja4_c(plain) == fingerprints.ja4_c(greased)


def test_no_sni_and_alpn_flags() -> None:
    hello = _client([ext_supported_groups([0x0017])])
    assert fingerprints.ja4_a(hello) == "t12i010100"


def test_ja4_counts_include_sni_and_alpn() -> None:
    hello = _client([ext_sni("a.example"), ext_alpn(["http/1.1"])])
    assert fingerprints.ja4_a(hello) == "t12d0102h1"


def test_alpn_single_character_is_doubled() -> None:
    hello = _client([ext_raw(0x0010, b"\x00\x02\x01h")])
    assert fingerprints.ja4_a(hello)[-2:] == "hh"


def test_alpn_non_alphanumeric_uses_hex() -> None:
    hello = _client([ext_raw(0x0010, b"\x00\x03\x02\xab\xcd")])
    assert fingerprints.ja4_a(hello)[-2:] == "ad"
    hello = _client([ext_raw(0x0010, b"\x00\x03\x02\x20\x61")])
    assert fingerprints.ja4_a(hello)[-2:] == "21"


def test_alpn_empty_value_gives_zero_zero() -> None:
    hello = _client([ext_raw(0x0010, b"\x00\x01\x00")])
    assert fingerprints.ja4_a(hello)[-2:] == "00"


def test_empty_cipher_and_extension_lists() -> None:
    body = b"\x03\x03" + b"\x22" * 32 + b"\x00" + b"\x00\x00" + b"\x01\x00" + b"\x00\x00"
    hello = tls.parse_client_hello(body)
    assert fingerprints.ja4_b(hello) == "000000000000"
    assert fingerprints.ja4_c(hello) == "000000000000"
    assert fingerprints.ja4_a(hello) == "t12i000000"
    assert fingerprints.ja3(hello) == hashlib.md5(b"771----").hexdigest()


def test_ja4_c_without_signature_algorithms() -> None:
    hello = _client([ext_raw(0x001B)])
    assert fingerprints.ja4_c(hello) == hashlib.sha256(b"001b").hexdigest()[:12]


def test_cipher_and_extension_counts_are_clamped() -> None:
    hello = _client([ext_raw(0x0005)], [0x1301] * 120 + [0x1302] * 1)
    assert fingerprints.ja4_a(hello)[4:6] == "99"


def test_version_codes() -> None:
    assert fingerprints.ja4_a(_client([], [0x1301])) == "t12i010000"
    hello = _client([ext_supported_versions([0x0303, 0x0304, 0x0301])])
    assert fingerprints.ja4_a(hello)[:3] == "t13"
    hello = _client([ext_supported_versions([0x0301])])
    assert fingerprints.ja4_a(hello)[:3] == "t10"
    assert fingerprints.version_label(0x0304) == "TLS 1.3"
    assert fingerprints.version_label(0x0300) == "SSL 3.0"
    assert fingerprints.version_label(0x1234) == "unknown (0x1234)"


def test_ja3_uses_the_legacy_version_for_tls13() -> None:
    hello = _client([ext_supported_versions([0x0304])])
    assert fingerprints.ja3_string(hello).startswith("771-")
    assert fingerprints.ja4_a(hello).startswith("t13")


@pytest.mark.parametrize(
    ("name", "ja3", "ja3s", "ja4"),
    [
        ("clienthello_sni.pcap", STANDARD_JA3, None, STANDARD_JA4),
        ("big_endian.pcap", STANDARD_JA3, None, STANDARD_JA4),
        ("clienthello_split.pcap", STANDARD_JA3, None, STANDARD_JA4),
        ("clienthello_out_of_order.pcap", STANDARD_JA3, None, STANDARD_JA4),
        ("tcp_options.pcap", STANDARD_JA3, None, STANDARD_JA4),
        ("clienthello_no_sni.pcap", NO_SNI_JA3, None, NO_SNI_JA4),
        ("serverhello.pcap", None, SERVER_JA3S, None),
        ("client_server.pcap", STANDARD_JA3, SERVER_JA3S, STANDARD_JA4),
    ],
)
def test_fingerprints_of_the_corpus_files(
    name: str, ja3: str | None, ja3s: str | None, ja4: str | None
) -> None:
    flow_list = analyse_pcap(PCAPS / name)
    assert len(flow_list) == 1
    flow = flow_list[0]
    assert (flow.ja3, flow.ja3s, flow.ja4) == (ja3, ja3s, ja4)


def test_standard_ciphers_are_stable() -> None:
    assert standard_ciphers()[0] == 0x0A0A


def test_ja4s_fingerprint() -> None:
    flow_list = analyse_pcap(PCAPS / "serverhello.pcap")
    assert len(flow_list) == 1
    assert flow_list[0].ja4s == "t130200_1301_a56c5b993250"
