"""Group TCP segments into connections and fingerprint the TLS handshakes."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import fingerprints, frames, pcap, tls
from .errors import TlsParseError
from .hashfile import KnownHash, Match, find_matches

#: Bytes per direction that we are willing to reassemble from the start of a stream.
MAX_STREAM_HEAD = 16 * 1024
#: Sequence offsets this far from the first byte are treated as garbage.
MAX_OFFSET = 1 << 24

Endpoint = tuple[str, int]


@dataclass
class Flow:
    """One TLS conversation, from the client's point of view."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    tls_version: str | None = None
    sni: str | None = None
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    matches: list[Match] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """Stable JSON representation."""
        return {
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "tls_version": self.tls_version,
            "sni": self.sni,
            "ja3": self.ja3,
            "ja3s": self.ja3s,
            "ja4": self.ja4,
            "matches": [
                {"family": match.family, "fields": list(match.fields), "source": match.source}
                for match in self.matches
            ],
        }


class _Stream:
    """Out-of-order tolerant reassembly of the start of one TCP direction."""

    def __init__(self) -> None:
        self.base: int | None = None
        self.chunks: dict[int, bytes] = {}

    def add(self, seq: int, payload: bytes) -> None:
        if self.base is None:
            self.base = seq
        offset = (seq - self.base) & 0xFFFF_FFFF
        if offset > MAX_OFFSET or offset in self.chunks:
            return
        self.chunks[offset] = payload

    def head(self) -> bytes:
        data = bytearray()
        while len(data) < MAX_STREAM_HEAD:
            chunk = self.chunks.get(len(data))
            if not chunk:
                break
            data += chunk
        return bytes(data[:MAX_STREAM_HEAD])


class _Connection:
    def __init__(self, first: frames.Segment) -> None:
        self.endpoints: tuple[Endpoint, Endpoint] = (
            (first.src_ip, first.src_port),
            (first.dst_ip, first.dst_port),
        )
        self.streams: tuple[_Stream, _Stream] = (_Stream(), _Stream())

    def index_of(self, segment: frames.Segment) -> int:
        if (segment.src_ip, segment.src_port) == self.endpoints[0]:
            return 0
        return 1

    def add(self, segment: frames.Segment) -> None:
        self.streams[self.index_of(segment)].add(segment.seq, segment.payload)


Hello = tls.ClientHello | tls.ServerHello


def _parse_stream(data: bytes) -> Hello | None:
    if not data:
        return None
    try:
        return tls.parse_handshake(data)
    except TlsParseError:
        return None


def _connection_flow(connection: _Connection) -> Flow | None:
    client_hello: tls.ClientHello | None = None
    server_hello: tls.ServerHello | None = None
    client_index: int | None = None

    for index in (0, 1):
        hello = _parse_stream(connection.streams[index].head())
        if isinstance(hello, tls.ClientHello) and client_hello is None:
            client_hello = hello
            client_index = index
        elif isinstance(hello, tls.ServerHello) and server_hello is None:
            server_hello = hello

    if client_hello is None and server_hello is None:
        return None

    if client_index is None:
        # Only a ServerHello: report it in the direction it was seen.
        server_index = _server_index(connection)
        if server_index is None:  # pragma: no cover - server_hello is not None here
            return None
        client_index = 1 - server_index

    source = connection.endpoints[client_index]
    destination = connection.endpoints[1 - client_index]

    version = client_hello.negotiated_version() if client_hello else None
    if version is None and server_hello is not None:
        version = server_hello.negotiated_version()

    flow = Flow(
        src_ip=source[0],
        src_port=source[1],
        dst_ip=destination[0],
        dst_port=destination[1],
        tls_version=fingerprints.version_label(version) if version is not None else None,
        sni=client_hello.server_name() if client_hello else None,
        ja3=fingerprints.ja3(client_hello) if client_hello else None,
        ja3s=fingerprints.ja3s(server_hello) if server_hello else None,
        ja4=fingerprints.ja4(client_hello) if client_hello else None,
    )
    return flow


def _server_index(connection: _Connection) -> int | None:
    for index in (0, 1):
        if isinstance(_parse_stream(connection.streams[index].head()), tls.ServerHello):
            return index
    return None


def flows_from_packets(packets: list[pcap.Packet]) -> list[Flow]:
    """Build the TLS flows of a packet list, in order of first appearance."""
    connections: dict[tuple[Endpoint, Endpoint], _Connection] = {}
    for packet in packets:
        segment = frames.decode(packet)
        if segment is None:
            continue
        key = _key(segment)
        connection = connections.get(key)
        if connection is None:
            connection = _Connection(segment)
            connections[key] = connection
        connection.add(segment)

    flows: list[Flow] = []
    for connection in connections.values():
        flow = _connection_flow(connection)
        if flow is not None:
            flows.append(flow)
    return flows


def _key(segment: frames.Segment) -> tuple[Endpoint, Endpoint]:
    first: Endpoint = (segment.src_ip, segment.src_port)
    second: Endpoint = (segment.dst_ip, segment.dst_port)
    return (first, second) if first <= second else (second, first)


def analyse_pcap(path: str | Path, known: list[KnownHash] | None = None) -> list[Flow]:
    """Read ``path`` and return its TLS flows, with matches when ``known`` is given."""
    flows = flows_from_packets(pcap.read_pcap(path))
    if known:
        for flow in flows:
            flow.matches = find_matches(known, ja3=flow.ja3, ja3s=flow.ja3s, ja4=flow.ja4)
    return flows
