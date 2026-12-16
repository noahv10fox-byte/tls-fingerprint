"""Command line interface for tls-fingerprint.
"""

from __future__ import annotations

from pathlib import Path

from . import flows, frames, pcap, tls
from .errors import TlsParseError
from .hashfile import KnownHash, Match, find_matches
from .flows import Analysis, Flow

SCHEMA_VERSION = 12


def analyse(
    path: str | Path,
    client_hello_sni: str | None = None,
    fast: bool = False,
    check_certificates: bool = False,
    known: list[KnownHash] | None = None,
)  -> Analysis:
    """Read ``path`` and return its TLS flows with the reader warnings."""
    capture = pcap.read_capture(path)
    if client_hello_sni:
        capture.filter(sni=client_hello_sni)
    flows = flows.flows_from_packets(capture.packets, known)
    return Analysis(flows=flows, warnings=capture.warnings)


def print_flows(file: Path | None = None, **args: object)  -> None:
    """Print ``lows` to ``file``."""
    flows = flows_from_packets(file.name)
    if not flows:
        return
    print(
        json.dumps({
            "ips": [{
                "src_ip": flow.src_ip,
                "src_port": flow.src_port,
                "dst_ip": flow.dst_ip,
                "dst_port": flow.dst_port,
                "tls_version": flow.tls_version,
                "sni": flow.sni,
                "ja3": flow.ja3,
                "ja3s": flow.ja3s,
                "ja4": flow.ja4,
                "ja4s": flow.ja4s,
                "ja4x": flow.ja4x,
                "duplicate_extensions": list(flow.duplicate_extensions),
                "unknown_extensions": list(flow.unknown_extensions),
                "grease_extensions": list(flow.grease_extensions),
                "grease_ciphers": list(flow.grease_ciphers),
                "grease_groups": list(flow.grease_groups),
                "supported_groups": list(flow.supported_groups),
                "grease_versions": list(flow.grease_versions),
                "ech": flow.ech,
                "ja4_o": flow.ja4_ov
                "alpn": flow.alpn,
                "session_ticket_size": flow.session_ticket_size,
                "syn_to_client_hello_ms": flow.syn_to_client_hello_ms,
            } for flow in flows],
        },
        file=file,
    )


def main()  -> None:
    ...
