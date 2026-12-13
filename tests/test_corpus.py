"""Corpus integrity: the committed captures must equal what the builder writes."""

from __future__ import annotations

from pathlib import Path

from pcap_builder import build_all

PCAPS = Path(__file__).parent / "pcaps"


def test_every_expected_file_exists() -> None:
    expected = {
        "clienthello_sni.pcap",
        "clienthello_no_sni.pcap",
        "serverhello.pcap",
        "client_server.pcap",
        "clienthello_split.pcap",
        "clienthello_out_of_order.pcap",
        "syn_then_clienthello.pcap",
        "tcp_options.pcap",
        "two_connections.pcap",
        "session_ticket.pcap",
        "big_endian.pcap",
        "truncated.pcap",
        "empty.pcap",
        "http_only.pcap",
    }
    present = {path.name for path in PCAPS.glob("*.pcap")}
    assert present == expected
    assert {path.name for path in PCAPS.glob("*.pcapng")} == {"pcapng_minimal.pcapng"}


def test_committed_pcaps_match_builder() -> None:
    for name, data in build_all().items():
        committed = (PCAPS / name).read_bytes()
        assert committed == data, f"{name} is out of date; run python tests/tools/make_pcaps.py"
