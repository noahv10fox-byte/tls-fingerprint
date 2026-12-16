"""Command line interface for tls-fingerprint."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from collections.abc import Sequence

from . import __version__
from .errors import TlsFingerprintError
from .flows import Flow, analyse
from .hashfile import load_hashfile

EXIT_OK = 0
EXIT_MATCH = 1
EXIT_ERROR = 2

SCHEMA_VERSION = 14

CSV_COLUMNS = (
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "tls_version",
    "sni",
    "alpn",
    "ja3",
    "ja3s",
    "ja4",
    "ja4s",
    "ja4x",
    "session_ticket_size",
    "syn_to_client_hello_ms",
    "families",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tls-fingerprint",
        description="JA3, JA3S and JA4 TLS fingerprints from pcap and pcapng files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="command")

    pcap_parser = subparsers.add_parser(
        "pcap",
        help="fingerprint every TLS flow of a capture file",
        description="Fingerprint every TLS flow of a pcap or pcapng file.",
    )
    pcap_parser.add_argument("pcap", metavar="PCAP", help="path of the pcap or pcapng file")
    pcap_parser.add_argument(
        "--format",
        choices=("text", "json", "csv"),
        default="text",
        help="output format (default: text)",
    )
    pcap_parser.add_argument(
        "--hashfile",
        metavar="FILE",
        help="known-hashes file (small YAML subset) used to label matching families",
    )
    diff_parser = subparsers.add_parser(
        "diff",
        help="compare the fingerprints of two captures",
        description="Compare the fingerprints of two capture files.",
    )
    diff_parser.add_argument("a", metavar="A", help="first capture file")
    diff_parser.add_argument("b", metavar="B", help="second capture file")
    diff_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Return the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "pcap":
            return _run_pcap(args)
        if args.command == "diff":
            return _run_diff(args)
    except TlsFingerprintError as exc:
        print(f"tls-fingerprint: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:  # pragma: no cover - depends on the reader of stdout
        return EXIT_ERROR
    return EXIT_ERROR  # pragma: no cover - argparse rejects unknown commands


def _run_pcap(args: argparse.Namespace) -> int:
    known = load_hashfile(args.hashfile) if args.hashfile else None
    analysis = analyse(args.pcap, known)
    for warning in analysis.warnings:
        print(f"tls-fingerprint: warning: {warning}", file=sys.stderr)

    if args.format == "json":
        payload = {
            "tool": "tls-fingerprint",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "pcap": str(args.pcap),
            "flows": [flow.as_dict() for flow in analysis.flows],
        }
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.format == "csv":
        sys.stdout.write(render_csv(analysis.flows))
    else:
        sys.stdout.write(render_text(str(args.pcap), analysis.flows, hash_labels=known is not None))

    has_match = any(flow.matches for flow in analysis.flows)
    return EXIT_MATCH if has_match else EXIT_OK


def _collect_values(flows: list[Flow], attr: str) -> list[str]:
    values = {getattr(flow, attr) for flow in flows}
    values.discard(None)
    return sorted(values)


def _run_diff(args: argparse.Namespace) -> int:
    analysis_a = analyse(args.a)
    analysis_b = analyse(args.b)
    flows_a = analysis_a.flows
    flows_b = analysis_b.flows

    for warning in analysis_a.warnings:
        print("tls-fingerprint: warning: " + warning, file=sys.stderr)
    for warning in analysis_b.warnings:
        print("tls-fingerprint: warning: " + warning, file=sys.stderr)

    attrs = ("ja3", "sni", "alpn")
    set_a = {attr: set(_collect_values(flows_a, attr)) for attr in attrs}
    set_b = {attr: set(_collect_values(flows_b, attr)) for attr in attrs}

    added = {attr: sorted(set_b[attr] - set_a[attr]) for attr in attrs}
    removed = {attr: sorted(set_a[attr] - set_b[attr]) for attr in attrs}

    has_diff = any(added[attr] or removed[attr] for attr in attrs)

    if args.format == "json":
        payload = {
            "tool": "tls-fingerprint",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "a": str(args.a),
            "b": str(args.b),
            "identical": not has_diff,
            "ja3": {"added": added["ja3"], "removed": removed["ja3"]},
            "sni": {"added": added["sni"], "removed": removed["sni"]},
            "alpn": {"added": added["alpn"], "removed": removed["alpn"]},
        }
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        lines = ["diff: " + str(args.a) + " vs " + str(args.b)]
        for label, key in (("ja3", "ja3"), ("sni", "sni"), ("alpn", "alpn")):
            for value in added[key]:
                lines.append("  " + label + " added: " + str(value))
            for value in removed[key]:
                lines.append("  " + label + " removed: " + str(value))
        if not has_diff:
            lines.append("  no differences")
        sys.stdout.write("\n".join(lines) + "\n")

    return 0 if not has_diff else 1


def render_text(path: str, flow_list: list[Flow], *, hash_labels: bool) -> str:
    """Human-readable report."""
    lines = [f"pcap: {path}", f"flows: {len(flow_list)}"]
    if hash_labels:
        lines.append(f"matches: {sum(1 for flow in flow_list if flow.matches)}")
    if not flow_list:
        lines.append("no TLS flows found")
        return "\n".join(lines) + "\n"

    for index, flow in enumerate(flow_list, start=1):
        lines = [f"pcap: {path}", f"flows: {len(flow_list)}"] if False else lines
        lines.append("")
        lines.append(
            f"flow {index}: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}"
        )
        lines.append(f"  tls_version: {flow.tls_version or '-'}")
        lines.append(f"  sni: {flow.sni or '-'}")
        lines.append(f"  ja3: {flow.ja3 or '-'}")
        lines.append(f"  ja3s: {flow.ja3s or '-'}")
        lines.append(f"  ja4: {flow.ja4 or '-'}")
        lines.append(f"  ja4s: {flow.ja4s or '-'}")
        lines.append(f"  ja4x: {flow.ja4x or '-'}")
        lines.append(f"  alpn: {flow.alpn or '-'}")
        lines.append(f"  session_ticket_size: {_empty(flow.session_ticket_size)}")
        lines.append(f"  syn_to_client_hello_ms: {_empty(flow.syn_to_client_hello_ms)}")
        for match in flow.matches:
            lines.append(f"  match: {match.family} (via {', '.join(match.fields)})")
    return "\n".join(lines) + "\n"


def _empty(value: int | float | None) -> str:
    return "-" if value is None else str(value)


def render_csv(flow_list: list[Flow]) -> str:
    """One line per flow, ready for a spreadsheet."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for flow in flow_list:
        writer.writerow(
            [
                flow.src_ip,
                flow.src_port,
                flow.dst_ip,
                flow.dst_port,
                flow.tls_version or "",
                flow.sni or "",
                flow.alpn or "",
                flow.ja3 or "",
                flow.ja3s or "",
                flow.ja4 or "",
                flow.ja4s or "",
                flow.ja4x or "",
                "" if flow.session_ticket_size is None else flow.session_ticket_size,
                "" if flow.syn_to_client_hello_ms is None else f"{flow.syn_to_client_hello_ms:.3f}",
                "|".join(match.family for match in flow.matches),
            ]
        )
    return buffer.getvalue()
