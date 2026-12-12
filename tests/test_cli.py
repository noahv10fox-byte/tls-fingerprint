"""CLI output, exit codes and error messages."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tls_fingerprint import __version__
from tls_fingerprint.cli import main

PCAPS = Path(__file__).parent / "pcaps"
REPO_ROOT = Path(__file__).resolve().parent.parent
KNOWN = REPO_ROOT / "hashes" / "known.yml"

SERVER_JA3S = "fe475b69302a615dc799ca14fbee4f37"


def _text_report(path: str, *, extra: list[str] | None = None) -> list[str]:
    lines = ["pcap: " + path, "flows: 1"]
    if extra:
        lines.extend(extra)
    lines.extend(
        [
            "",
            "flow 1: 10.0.0.10:50000 -> 10.0.0.20:443",
            "  tls_version: TLS 1.3",
            "  sni: example.com",
            "  ja3: e0cbeb7cfa2cd2806d3d1f9e8f99b7a5",
            "  ja3s: -",
            "  ja4: t13d1510h2_8daaf6152771_42e4ae2b70ac",
        ]
    )
    return lines


def test_text_report(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(PCAPS / "clienthello_sni.pcap")
    assert main(["pcap", path]) == 0
    assert capsys.readouterr().out.splitlines() == _text_report(path)


def test_text_report_of_client_and_server(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(PCAPS / "client_server.pcap")
    assert main(["pcap", path]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert f"  ja3s: {SERVER_JA3S}" in lines


def test_no_tls_flows(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(PCAPS / "http_only.pcap")
    assert main(["pcap", path]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "pcap: " + path,
        "flows: 0",
        "no TLS flows found",
    ]


def test_json_report(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(PCAPS / "client_server.pcap")
    assert main(["pcap", path, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["tool"] == "tls-fingerprint"
    assert report["version"] == __version__
    assert report["pcap"] == path
    assert list(report) == ["tool", "version", "pcap", "flows"]
    assert len(report["flows"]) == 1
    flow = report["flows"][0]
    assert flow["src_ip"] == "10.0.0.10"
    assert flow["src_port"] == 50000
    assert flow["dst_ip"] == "10.0.0.20"
    assert flow["dst_port"] == 443
    assert flow["tls_version"] == "TLS 1.3"
    assert flow["sni"] == "example.com"
    assert flow["ja3"] == "e0cbeb7cfa2cd2806d3d1f9e8f99b7a5"
    assert flow["ja3s"] == SERVER_JA3S
    assert flow["ja4"] == "t13d1510h2_8daaf6152771_42e4ae2b70ac"
    assert flow["matches"] == []


def test_json_report_without_flows(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["pcap", str(PCAPS / "http_only.pcap"), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["flows"] == []


def test_hashfile_labels_the_demo_family(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(PCAPS / "clienthello_sni.pcap")
    assert main(["pcap", path, "--hashfile", str(KNOWN)]) == 1
    out = capsys.readouterr().out
    assert "matches: 1" in out
    assert "  match: Example family (demo) (via ja3, ja4)" in out


def test_hashfile_match_in_json(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(PCAPS / "clienthello_sni.pcap")
    assert main(["pcap", path, "--hashfile", str(KNOWN), "--format", "json"]) == 1
    flow = json.loads(capsys.readouterr().out)["flows"][0]
    assert flow["matches"] == [
        {
            "family": "Example family (demo)",
            "fields": ["ja3", "ja4"],
            "source": "this repository, tests/pcaps/clienthello_sni.pcap",
        }
    ]


def test_exit_code_1_on_ja3s_match(tmp_path: Path) -> None:
    hashfile = tmp_path / "known.yml"
    hashfile.write_text(f"families:\n  - family: Server test\n    ja3s: {SERVER_JA3S}\n")
    assert main(["pcap", str(PCAPS / "serverhello.pcap"), "--hashfile", str(hashfile)]) == 1


def test_exit_code_0_when_nothing_matches(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hashfile = tmp_path / "known.yml"
    hashfile.write_text(
        "families:\n  - family: Unknown\n    ja3: 00000000000000000000000000000000\n"
    )
    assert main(["pcap", str(PCAPS / "clienthello_sni.pcap"), "--hashfile", str(hashfile)]) == 0
    assert "matches: 0" in capsys.readouterr().out


@pytest.mark.parametrize(
    "name",
    ["truncated.pcap", "empty.pcap"],
)
def test_exit_code_2_on_broken_pcap(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["pcap", str(PCAPS / name)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("tls-fingerprint: error: ")
    assert "Traceback" not in captured.err


def test_exit_code_2_on_missing_pcap(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["pcap", str(PCAPS / "nope.pcap")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_exit_code_2_on_bad_hashfile(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    hashfile = tmp_path / "known.yml"
    hashfile.write_text("families:\n  - family: Broken\n    ja3: nope\n")
    assert main(["pcap", str(PCAPS / "clienthello_sni.pcap"), "--hashfile", str(hashfile)]) == 2
    assert "invalid ja3" in capsys.readouterr().err


def test_exit_code_2_on_missing_hashfile(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["pcap", str(PCAPS / "clienthello_sni.pcap"), "--hashfile", "nope.yml"]) == 2
    assert "no such file" in capsys.readouterr().err


def test_command_is_required() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_subprocess_reports_errors_without_traceback() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "tls_fingerprint", "pcap", str(PCAPS / "truncated.pcap")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert "truncated packet" in result.stderr
    assert "Traceback" not in result.stderr


def test_subprocess_version() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "tls_fingerprint", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == f"tls-fingerprint {__version__}"
