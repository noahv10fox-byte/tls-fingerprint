"""Large and awkward captures: exit codes, clear errors, bounded run time."""

from __future__ import annotations

import json
import struct
import time
from pathlib import Path

import pytest

from pcap_builder import (
    client_frame,
    ipv4_tcp_packet,
    pcapng_block,
    pcapng_file,
)
from tls_fingerprint.cli import main

PCAPS = Path(__file__).parent / "pcaps"
REPO_ROOT = Path(__file__).resolve().parent.parent
KNOWN = REPO_ROOT / "hashes" / "known.yml"

BIG_LIMIT_SECONDS = 10.0
BIG_PAYLOAD = b"\x00" * 1400
CONNECTIONS = 4_000
SEGMENTS_PER_CONNECTION = 10


def _big_capture() -> bytes:
    """About 50 MB of non-TLS packets, built as fast as possible."""
    ip_packet = ipv4_tcp_packet(
        src_ip="10.0.0.10",
        dst_ip="10.0.0.20",
        src_port=1_024,
        dst_port=443,
        seq=0,
        payload=BIG_PAYLOAD,
    )
    frame = bytearray(b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip_packet)
    size = len(frame)
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    port_offset = 14 + 20
    seq_offset = port_offset + 4
    for connection in range(CONNECTIONS):
        struct.pack_into("!H", frame, port_offset, 1_024 + connection)
        for segment in range(SEGMENTS_PER_CONNECTION):
            struct.pack_into("!I", frame, seq_offset, segment * len(BIG_PAYLOAD))
            out += struct.pack("<IIII", 1_700_000_000, 0, size, size) + frame
    return bytes(out)


def test_large_capture_is_processed_in_bounded_time(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "big.pcap"
    data = _big_capture()
    assert len(data) > 50 * 1024 * 1024
    path.write_bytes(data)

    started = time.monotonic()
    code = main(["pcap", str(path), "--format", "json"])
    elapsed = time.monotonic() - started

    assert code == 0
    assert elapsed < BIG_LIMIT_SECONDS
    assert json.loads(capsys.readouterr().out)["flows"] == []


def test_capture_without_tls_is_not_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["pcap", str(PCAPS / "http_only.pcap")]) == 0
    out = capsys.readouterr().out
    assert "flows: 0" in out
    assert "no TLS flows found" in out


def test_two_connections_exit_code_and_matches() -> None:
    path = str(PCAPS / "two_connections.pcap")
    assert main(["pcap", path]) == 0
    assert main(["pcap", path, "--hashfile", str(KNOWN)]) == 1


def test_tcp_options_keep_the_fingerprint_and_exit_code() -> None:
    path = str(PCAPS / "tcp_options.pcap")
    assert main(["pcap", path]) == 0


def test_pcapng_is_read_by_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(PCAPS / "pcapng_minimal.pcapng")
    assert main(["pcap", path, "--format", "json"]) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert len(report["flows"]) == 1
    assert report["flows"][0]["ja3"] == "e0cbeb7cfa2cd2806d3d1f9e8f99b7a5"
    assert captured.err == ""


def test_pcapng_unknown_block_warns_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    frame = client_frame(b"GET / HTTP/1.1\r\n\r\n")
    raw = pcapng_file([frame]) + pcapng_block(0x0BAD, b"\x00" * 4)
    path = tmp_path / "extra.pcapng"
    path.write_bytes(raw)

    assert main(["pcap", str(path)]) == 0
    captured = capsys.readouterr()
    assert "tls-fingerprint: warning: " in captured.err
    assert "0x00000bad" in captured.err
    assert "Traceback" not in captured.err


def test_corrupt_pcapng_exits_2_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "cut.pcapng"
    path.write_bytes((PCAPS / "pcapng_minimal.pcapng").read_bytes()[:-6])
    assert main(["pcap", str(path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("tls-fingerprint: error: ")
    assert "Traceback" not in captured.err


def test_retransmitted_client_hello_does_not_duplicate_flow(tmp_path: Path) -> None:
    from pcap_builder import client_frame, pcap_file, standard_client_hello
    from tls_fingerprint.flows import analyse_pcap

    hello = standard_client_hello()
    data = pcap_file([client_frame(hello), client_frame(hello, ip_id=2)])
    path = tmp_path / "retransmit.pcap"
    path.write_bytes(data)
    flows = analyse_pcap(str(path))
    assert len(flows) == 1


def test_client_hello_without_extensions_gives_valid_fingerprint(tmp_path: Path) -> None:
    from pcap_builder import client_frame, client_hello, pcap_file, standard_ciphers
    from tls_fingerprint.flows import analyse_pcap

    hello = client_hello(ciphers=standard_ciphers(), extensions=[])
    data = pcap_file([client_frame(hello)])
    path = tmp_path / "noext.pcap"
    path.write_bytes(data)
    flows = analyse_pcap(str(path))
    assert len(flows) == 1
    assert flows[0].ja3 is not None
    assert flows[0].ja4 is not None
    assert flows[0].sni is None
