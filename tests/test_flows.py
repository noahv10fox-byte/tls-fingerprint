"""Flow fields and TCP reassembly: order, gaps, SYN timing, ALPN, tickets."""

from __future__ import annotations

from pathlib import Path

from pcap_builder import (
    client_frame,
    client_hello,
    ext_alpn,
    ext_session_ticket,
    ext_sni,
    pcap_file,
    standard_ciphers,
    standard_client_hello,
)
from tls_fingerprint import pcap
from tls_fingerprint.flows import Flow, analyse_pcap, flows_from_packets

PCAPS = Path(__file__).parent / "pcaps"

STANDARD_JA3 = "e0cbeb7cfa2cd2806d3d1f9e8f99b7a5"
STANDARD_JA4 = "t13d1510h2_8daaf6152771_42e4ae2b70ac"


def _flows_of(frames: list[bytes]) -> list[Flow]:
    capture = pcap.parse_capture(pcap_file(frames))
    return flows_from_packets(capture.packets)


def test_clienthello_in_three_out_of_order_segments() -> None:
    flows = analyse_pcap(PCAPS / "clienthello_out_of_order.pcap")
    assert len(flows) == 1
    assert flows[0].ja3 == STANDARD_JA3
    assert flows[0].ja4 == STANDARD_JA4
    assert flows[0].sni == "example.com"


def test_overlapping_segments_are_reassembled() -> None:
    hello = standard_client_hello()
    flows = _flows_of(
        [
            client_frame(hello[:60], seq=1_000),
            client_frame(hello[:60], seq=1_000, ip_id=2),
            client_frame(hello[60:], seq=1_060, ip_id=3),
        ]
    )
    assert len(flows) == 1
    assert flows[0].ja3 == STANDARD_JA3


def test_duplicate_extensions_are_reported() -> None:
    hello = client_hello(
        ciphers=[0xC02F],
        extensions=[ext_sni("example.com"), ext_sni("example.com")],
    )
    flows = _flows_of([client_frame(hello)])
    assert len(flows) == 1
    assert flows[0].duplicate_extensions == (0,)


def test_grease_extensions_are_reported() -> None:
    flows = analyse_pcap(PCAPS / "clienthello_sni.pcap")
    assert len(flows) == 1
    assert flows[0].grease_extensions == (0x1A1A,)


def test_grease_ciphers_are_reported() -> None:
    hello = client_hello(ciphers=standard_ciphers(), extensions=[ext_sni("example.com")])
    flows = _flows_of([client_frame(hello)])
    assert len(flows) == 1
    assert flows[0].grease_ciphers == (0x0A0A,)
    assert flows[0].as_dict()["grease_ciphers"] == [0x0A0A]


def test_grease_ciphers_are_sorted_and_deduplicated() -> None:
    hello = client_hello(
        ciphers=[0xFAFA, 0x1301, 0x0A0A, 0xFAFA, 0x1A1A],
        extensions=[ext_sni("example.com")],
    )
    flows = _flows_of([client_frame(hello)])
    assert flows[0].grease_ciphers == (0x0A0A, 0x1A1A, 0xFAFA)


def test_no_grease_ciphers_gives_empty_list() -> None:
    hello = client_hello(ciphers=[0x1301, 0xC02F], extensions=[ext_sni("example.com")])
    flows = _flows_of([client_frame(hello)])
    assert flows[0].grease_ciphers == ()


def test_a_gap_stops_the_stream() -> None:
    hello = standard_client_hello()
    flows = _flows_of(
        [
            client_frame(hello[:60], seq=1_000),
            client_frame(hello[60:], seq=1_110, ip_id=2),
        ]
    )
    assert flows == []


def test_tcp_options_do_not_change_the_fingerprint() -> None:
    flows = analyse_pcap(PCAPS / "tcp_options.pcap")
    assert len(flows) == 1
    assert flows[0].ja3 == STANDARD_JA3
    assert flows[0].ja4 == STANDARD_JA4


def test_syn_to_client_hello_time_is_reported() -> None:
    flows = analyse_pcap(PCAPS / "syn_then_clienthello.pcap")
    assert len(flows) == 1
    assert flows[0].syn_to_client_hello_ms == 250.0


def test_syn_to_client_hello_time_is_absent_without_a_syn() -> None:
    flow = analyse_pcap(PCAPS / "clienthello_sni.pcap")[0]
    assert flow.syn_to_client_hello_ms is None


def test_no_flow_from_a_lone_syn() -> None:
    flows = _flows_of([client_frame(b"", seq=999, flags=0x02)])
    assert flows == []


def test_session_ticket_and_negotiated_alpn() -> None:
    flow = analyse_pcap(PCAPS / "session_ticket.pcap")[0]
    assert flow.tls_version == "TLS 1.2"
    assert flow.alpn == "h2"
    assert flow.session_ticket_size == 48


def test_alpn_offered_by_the_client_is_used_without_a_server_hello() -> None:
    flow = analyse_pcap(PCAPS / "clienthello_sni.pcap")[0]
    assert flow.alpn == "h2"
    assert flow.session_ticket_size is None


def test_ticket_from_a_client_hello_extension() -> None:
    hello = client_hello(
        ciphers=[0x1301],
        extensions=[ext_sni("example.com"), ext_session_ticket(b"t" * 16)],
    )
    flow = flows_from_packets(pcap.parse_capture(pcap_file([client_frame(hello)])).packets)[0]
    assert flow.session_ticket_size == 16


def test_two_connections_to_the_same_destination() -> None:
    flows = analyse_pcap(PCAPS / "two_connections.pcap")
    assert len(flows) == 2
    assert [flow.src_port for flow in flows] == [50_000, 50_001]
    assert {flow.dst_port for flow in flows} == {443}
    assert all(flow.ja3 == STANDARD_JA3 for flow in flows)


def test_alpn_list_keeps_the_first_value() -> None:
    hello = client_hello(
        ciphers=[0x1301],
        extensions=[ext_alpn(["http/1.1", "h2"])],
    )
    flow = flows_from_packets(pcap.parse_capture(pcap_file([client_frame(hello)])).packets)[0]
    assert flow.alpn == "http/1.1"
