"""Diff command: compare two captures and report what changed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pcap_builder import (
    client_frame,
    client_hello,
    ext_alpn,
    ext_session_ticket,
    ext_sni,
    ext_supported_versions,
    pcap_file,
    standard_ciphers,
    standard_client_hello,
)
from tls_fingerprint.cli import main


def _write(path: Path, data: bytes) -> str:
    path.write_bytes(data)
    return str(path)


def _two_flows_pcap() -> bytes:
    hello_a = standard_client_hello()
    hello_b = client_hello(
        ciphers=standard_ciphers(),
        extensions=[
            ext_sni("other.test"),
            ext_alpn(["http/1.1"]),
            ext_supported_versions([0x0304, 0x0303]),
        ],
    )
    return pcap_file(
        [
            client_frame(hello_a, src_port=50000, ip_id=1),
            client_frame(hello_b, src_port=50001, ip_id=2),
        ]
    )


def _three_flows_pcap_sharing_one() -> bytes:
    hello_shared = standard_client_hello()
    hello_c = client_hello(
        ciphers=standard_ciphers(),
        extensions=[
            ext_sni("third.test"),
            ext_alpn(["h2"]),
            ext_supported_versions([0x0304, 0x0303]),
        ],
    )
    hello_d = client_hello(
        ciphers=standard_ciphers(),
        extensions=[
            ext_sni("fourth.test"),
            ext_alpn(["h2"]),
            ext_session_ticket(b"x" * 16),
            ext_supported_versions([0x0304, 0x0303]),
        ],
    )
    return pcap_file(
        [
            client_frame(hello_shared, src_port=51000, ip_id=10),
            client_frame(hello_c, src_port=51001, ip_id=11),
            client_frame(hello_d, src_port=51002, ip_id=12),
        ]
    )


def test_diff_text_reports_changes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a = _write(tmp_path / "a.pcap", _two_flows_pcap())
    b = _write(tmp_path / "b.pcap", _three_flows_pcap_sharing_one())
    code = main(["diff", a, b])
    out = capsys.readouterr().out
    assert code == 1
    assert out == (
        "diff: " + a + " vs " + b + "\n"
        "  ja3 added: e67617bd2828ec61c5938276a1cc5191\n"
        "  sni added: fourth.test\n"
        "  sni added: third.test\n"
        "  sni removed: other.test\n"
        "  alpn removed: http/1.1\n"
    )


def test_diff_json_reports_changes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a = _write(tmp_path / "a.pcap", _two_flows_pcap())
    b = _write(tmp_path / "b.pcap", _three_flows_pcap_sharing_one())
    code = main(["diff", a, b, "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert report["tool"] == "tls-fingerprint"
    assert report["a"] == a
    assert report["b"] == b
    assert report["identical"] is False
    assert report["ja3"]["added"] == ["e67617bd2828ec61c5938276a1cc5191"]
    assert report["sni"]["added"] == ["fourth.test", "third.test"]
    assert report["sni"]["removed"] == ["other.test"]
    assert report["alpn"]["added"] == []
    assert report["alpn"]["removed"] == ["http/1.1"]


def test_diff_identical_returns_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a = _write(tmp_path / "a.pcap", _two_flows_pcap())
    b = _write(tmp_path / "b.pcap", _two_flows_pcap())
    code = main(["diff", a, b])
    out = capsys.readouterr().out
    assert code == 0
    assert out == "diff: " + a + " vs " + b + "\n  no differences\n"


def test_diff_missing_file_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["diff", "nope-a.pcap", "nope-b.pcap"])
    err = capsys.readouterr().err
    assert code == 2
    assert "no such file" in err.lower() or "cannot" in err.lower()


def test_diff_not_a_pcap_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = _write(tmp_path / "bad.pcap", b"this is not a pcap file at all\n")
    good = _write(tmp_path / "good.pcap", _two_flows_pcap())
    code = main(["diff", good, bad])
    err = capsys.readouterr().err
    assert code == 2
    assert "tls-fingerprint: error:" in err
    assert "not a pcap file" in err
