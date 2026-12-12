"""Command line interface for tls-fingerprint."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from . import __version__
from .errors import TlsFingerprintError
from .flows import Flow, analyse_pcap
from .hashfile import load_hashfile

EXIT_OK = 0
EXIT_MATCH = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tls-fingerprint",
        description="JA3, JA3S and JA4 TLS fingerprints from pcap files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="command")

    pcap_parser = subparsers.add_parser(
        "pcap",
        help="fingerprint every TLS flow of a pcap file",
        description="Fingerprint every TLS flow of a pcap file.",
    )
    pcap_parser.add_argument("pcap", metavar="PCAP", help="path of the pcap file")
    pcap_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    pcap_parser.add_argument(
        "--hashfile",
        metavar="FILE",
        help="known-hashes file (small YAML subset) used to label matching families",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Return the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "pcap":
            return _run_pcap(args)
    except TlsFingerprintError as exc:
        print(f"tls-fingerprint: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:  # pragma: no cover - depends on the reader of stdout
        return EXIT_ERROR
    return EXIT_ERROR  # pragma: no cover - argparse rejects unknown commands


def _run_pcap(args: argparse.Namespace) -> int:
    known = load_hashfile(args.hashfile) if args.hashfile else None
    flow_list = analyse_pcap(args.pcap, known)

    if args.format == "json":
        payload = {
            "tool": "tls-fingerprint",
            "version": __version__,
            "pcap": str(args.pcap),
            "flows": [flow.as_dict() for flow in flow_list],
        }
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render_text(str(args.pcap), flow_list, hash_labels=known is not None))

    has_match = any(flow.matches for flow in flow_list)
    return EXIT_MATCH if has_match else EXIT_OK


def render_text(path: str, flow_list: list[Flow], *, hash_labels: bool) -> str:
    """Human-readable report."""
    lines = [f"pcap: {path}", f"flows: {len(flow_list)}"]
    if hash_labels:
        lines.append(f"matches: {sum(1 for flow in flow_list if flow.matches)}")
    if not flow_list:
        lines.append("no TLS flows found")
        return "\n".join(lines) + "\n"

    for index, flow in enumerate(flow_list, start=1):
        lines.append("")
        lines.append(
            f"flow {index}: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}"
        )
        lines.append(f"  tls_version: {flow.tls_version or '-'}")
        lines.append(f"  sni: {flow.sni or '-'}")
        lines.append(f"  ja3: {flow.ja3 or '-'}")
        lines.append(f"  ja3s: {flow.ja3s or '-'}")
        lines.append(f"  ja4: {flow.ja4 or '-'}")
        for match in flow.matches:
            lines.append(f"  match: {match.family} (via {', '.join(match.fields)})")
    return "\n".join(lines) + "\n"
