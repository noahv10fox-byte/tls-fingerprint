"""Group TCP segments into connections and fingerprint the TLS handshakes."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import cert, fingerprints, frames, pcap, tls
from .errors import TlsParseError
from .hashfile import KnownHash, Match, find_matches

#: Bytes per direction that we are willing to reassemble from the start of a stream.
MAX_STREAM_HEAD = 16 * 1024
#: Sequence offsets this far from the first byte are treated as garbage.
MAX_OFFSET = 1 << 24

Endpoint = tuple[str, int]
#: Extension types the tool recognises or that are registered TLS extensions.
#: Anything else (and not GREASE) is reported as an unknown extension.
_KNOWN_EXTENSIONS = frozenset(
    {
        0,  # server_name
        1,  # max_fragment_length
        2,  # client_certificate_url
        3,  # trusted_ca_keys
        4,  # truncated_hmac
        5,  # status_request
        6,  # user_mapping
        7,  # client_authz
        8,  # server_authz
        9,  # cert_type
        10,  # supported_groups
        11,  # ec_point_formats
        12,  # srp
        13,  # signature_algorithms
        14,  # use_srtp
        15,  # heartbeat
        16,  # alpn
        17,  # status_request_v2
        18,  # signed_certificate_timestamp
        19,  # client_certificate_type
        20,  # server_certificate_type
        21,  # padding
        22,  # encrypt_then_mac
        23,  # extended_master_secret
        24,  # token_binding
        25,  # cached_info
        26,  # tls_lts
        27,  # compress_certificate
        28,  # record_size_limit
        29,  # pwd_protect
        30,  # pwd_clear
        31,  # password_salt
        32,  # ticket_pinning
        33,  # tls_cert_with_extern_psk
        34,  # delegated_credentials
        35,  # session_ticket
        36,  # TLMSP
        37,  # TLMSP_proxying
        38,  # TLMSP_delegate
        39,  # supported_ekt_ciphers
        40,  # pre_shared_key
        41,  # early_data
        42,  # supported_versions
        43,  # cookie
        44,  # psk_key_exchange_modes
        45,  # certificate_authorities
        46,  # oid_filters
        47,  # post_handshake_auth
        48,  # signature_algorithms_cert
        49,  # key_share
        51,  # connection_id
        52,  # external_id_hash
        53,  # external_session_id
        54,  # quic_transport_parameters
        55,  # ticket_request
        56,  # dnssec_chain
        57,  # renegotiation_info  # 0xFF01 handled separately
        65281,  # renegotiation_info
        65037,  # encrypted_client_hello
    }
)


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
    ja4s: str | None = None
    ja4x: str | None = None
    duplicate_extensions: tuple[int, ...] = ()
    unknown_extensions: tuple[int, ...] = ()
    grease_extensions: tuple[int, ...] = ()
    grease_ciphers: tuple[int, ...] = ()
    grease_groups: tuple[int, ...] = ()
    supported_groups: tuple[int, ...] = ()
    signature_algorithms: tuple[int, ...] = ()
    supported_versions: tuple[int, ...] = ()
    grease_versions: tuple[int, ...] = ()
    renegotiation: bool = False
    ech: bool = False
    early_data: bool = False
    post_handshake_auth: bool = False
    ja4_o: str | None = None
    alpn: str | None = None
    session_ticket_size: int | None = None
    syn_to_client_hello_ms: float | None = None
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
            "ja4s": self.ja4s,
            "ja4x": self.ja4x,
            "duplicate_extensions": list(self.duplicate_extensions),
            "unknown_extensions": list(self.unknown_extensions),
            "grease_extensions": list(self.grease_extensions),
            "grease_ciphers": list(self.grease_ciphers),
            "grease_groups": list(self.grease_groups),
            "supported_groups": list(self.supported_groups),
            "signature_algorithms": list(self.signature_algorithms),
            "supported_versions": list(self.supported_versions),
            "grease_versions": list(self.grease_versions),
            "renegotiation": self.renegotiation,
            "ech": self.ech,
            "early_data": self.early_data,
            "post_handshake_auth": self.post_handshake_auth,
            "ja4_o": self.ja4_o,
            "alpn": self.alpn,
            "session_ticket_size": self.session_ticket_size,
            "syn_to_client_hello_ms": self.syn_to_client_hello_ms,
            "matches": [
                {"family": match.family, "fields": list(match.fields), "source": match.source}
                for match in self.matches
            ],
        }


class _Stream:
    """Out-of-order tolerant reassembly of the start of one TCP direction."""

    def __init__(self) -> None:
        self.syn_seq: int | None = None
        self.chunks: list[tuple[int, bytes, float]] = []

    def set_syn(self, seq: int) -> None:
        self.syn_seq = seq + 1

    def add(self, seq: int, payload: bytes, timestamp: float) -> None:
        if payload:
            self.chunks.append((seq, payload, timestamp))

    def base_seq(self) -> int | None:
        if self.syn_seq is not None:
            return self.syn_seq
        if not self.chunks:
            return None
        return min(chunk[0] for chunk in self.chunks)

    def head(self) -> bytes:
        base = self.base_seq()
        if base is None:
            return b""
        data = bytearray()
        for seq, payload, _timestamp in sorted(self.chunks, key=lambda chunk: chunk[0]):
            offset = (seq - base) & 0xFFFF_FFFF
            if offset > MAX_OFFSET:
                continue
            if offset > len(data):
                break  # A gap: the rest is not the start of the stream.
            if offset < len(data):
                skip = len(data) - offset
                if skip >= len(payload):
                    continue
                payload = payload[skip:]
            data += payload
            if len(data) >= MAX_STREAM_HEAD:
                break
        return bytes(data[:MAX_STREAM_HEAD])

    def start_timestamp(self) -> float | None:
        """Timestamp of the segment that holds the first byte of the stream."""
        base = self.base_seq()
        if base is None:
            return None
        for seq, _payload, timestamp in self.chunks:
            if seq == base:
                return timestamp
        return None


class _Connection:
    def __init__(self, first: frames.Segment) -> None:
        self.endpoints: tuple[Endpoint, Endpoint] = (
            (first.src_ip, first.src_port),
            (first.dst_ip, first.dst_port),
        )
        self.streams: tuple[_Stream, _Stream] = (_Stream(), _Stream())
        self.syn_times: tuple[float | None, float | None] = (None, None)

    def index_of(self, segment: frames.Segment) -> int:
        if (segment.src_ip, segment.src_port) == self.endpoints[0]:
            return 0
        return 1

    def add(self, segment: frames.Segment) -> None:
        index = self.index_of(segment)
        is_syn = bool(segment.flags & frames.TCP_SYN) and not segment.flags & frames.TCP_ACK
        if is_syn and self.syn_times[index] is None:
            times = list(self.syn_times)
            times[index] = segment.timestamp
            self.syn_times = (times[0], times[1])
            self.streams[index].set_syn(segment.seq)
        self.streams[index].add(segment.seq, segment.payload, segment.timestamp)


Hello = tls.ClientHello | tls.ServerHello


def _parse_stream(data: bytes) -> Hello | None:
    if not data:
        return None
    try:
        return tls.parse_handshake(data)
    except TlsParseError:
        return None


def _decode_alpn(value: bytes) -> str:
    return value.decode("utf-8", "backslashreplace")


def _connection_flow(connection: _Connection) -> Flow | None:
    hellos = (
        _parse_stream(connection.streams[0].head()),
        _parse_stream(connection.streams[1].head()),
    )
    client_index: int | None = None
    server_index: int | None = None
    for index, hello in enumerate(hellos):
        if isinstance(hello, tls.ClientHello) and client_index is None:
            client_index = index
        elif isinstance(hello, tls.ServerHello) and server_index is None:
            server_index = index

    if client_index is None and server_index is None:
        return None
    if client_index is None:
        if server_index is None:  # pragma: no cover - covered by the check above
            return None
        # Only a ServerHello: report it in the direction it was seen.
        client_index = 1 - server_index

    parsed_client = hellos[client_index]
    client = parsed_client if isinstance(parsed_client, tls.ClientHello) else None
    parsed_server = hellos[server_index] if server_index is not None else None
    server = parsed_server if isinstance(parsed_server, tls.ServerHello) else None

    source = connection.endpoints[client_index]
    destination = connection.endpoints[1 - client_index]

    version = server.negotiated_version() if server is not None else None
    if version is None and client is not None:
        version = client.negotiated_version()

    alpn: str | None = None
    if server is not None and server.alpn_protocols():
        alpn = _decode_alpn(server.alpn_protocols()[0])
    if alpn is None and client is not None and client.alpn_protocols():
        alpn = _decode_alpn(client.alpn_protocols()[0])

    ticket: int | None = None
    if server_index is not None:
        ticket = tls.new_session_ticket_length(connection.streams[server_index].head())
    if ticket is None and client is not None:
        ticket_data = client.extension_data(tls.EXT_SESSION_TICKET)
        if ticket_data:
            ticket = len(ticket_data)

    duplicate_extensions: tuple[int, ...] = ()
    if client is not None:
        seen: set[int] = set()
        duplicates: set[int] = set()
        for extension in client.extensions:
            if extension.type in seen:
                duplicates.add(extension.type)
            seen.add(extension.type)
        duplicate_extensions = tuple(sorted(duplicates))

    unknown_extensions: tuple[int, ...] = ()
    if client is not None:
        unknown: set[int] = set()
        for extension in client.extensions:
            if tls.is_grease(extension.type):
                continue
            if extension.type not in _KNOWN_EXTENSIONS:
                unknown.add(extension.type)
        unknown_extensions = tuple(sorted(unknown))

    grease_extensions: tuple[int, ...] = ()
    if client is not None:
        grease: set[int] = set()
        for extension in client.extensions:
            if tls.is_grease(extension.type):
                grease.add(extension.type)
        grease_extensions = tuple(sorted(grease))

    grease_ciphers: tuple[int, ...] = ()
    if client is not None:
        grease_cipher: set[int] = set()
        for cipher in client.ciphers:
            if tls.is_grease(cipher):
                grease_cipher.add(cipher)
        grease_ciphers = tuple(sorted(grease_cipher))

    grease_groups: tuple[int, ...] = ()
    if client is not None:
        grease_group: set[int] = set()
        for group in client.supported_groups():
            if tls.is_grease(group):
                grease_group.add(group)
        grease_groups = tuple(sorted(grease_group))

    supported_groups: tuple[int, ...] = ()
    if client is not None:
        supported_group: set[int] = set()
        for group in client.supported_groups():
            if not tls.is_grease(group):
                supported_group.add(group)
        supported_groups = tuple(sorted(supported_group))

    signature_algorithms: tuple[int, ...] = ()
    if client is not None:
        signature_algorithm: set[int] = set()
        for algorithm in client.signature_algorithms():
            if not tls.is_grease(algorithm):
                signature_algorithm.add(algorithm)
        signature_algorithms = tuple(sorted(signature_algorithm))

    supported_versions: tuple[int, ...] = ()
    if client is not None:
        supported_version: set[int] = set()
        for cand in client.supported_versions():
            if not tls.is_grease(cand):
                supported_version.add(cand)
        supported_versions = tuple(sorted(supported_version))

    grease_versions: tuple[int, ...] = ()
    if client is not None:
        grease_version: set[int] = set()
        for cand in client.supported_versions():
            if tls.is_grease(cand):
                grease_version.add(cand)
        grease_versions = tuple(sorted(grease_version))

    renegotiation: bool = False
    if client is not None:
        renegotiation = any(extension.type in (0xFF01, 65281) for extension in client.extensions)

    early_data: bool = False
    if client is not None:
        early_data = any(extension.type == 42 for extension in client.extensions)

    post_handshake_auth: bool = False
    if client is not None:
        post_handshake_auth = any(extension.type == 47 for extension in client.extensions)

    ech: bool = False
    if client is not None:
        ech = any(extension.type == 65037 for extension in client.extensions)

    ja4_o_value: str | None = None
    if client is not None:
        ja4_o_value = fingerprints.ja4_o(client)

    ja4x_value: str | None = None
    if server_index is not None:
        chain = cert.certificate_chain(connection.streams[server_index].head())
        if chain:
            ja4x_value = cert.ja4x(chain[0])

    syn_to_hello: float | None = None
    syn_time = connection.syn_times[client_index]
    first_payload = connection.streams[client_index].start_timestamp()
    if syn_time is not None and first_payload is not None and first_payload >= syn_time:
        syn_to_hello = round((first_payload - syn_time) * 1000.0, 3)

    return Flow(
        src_ip=source[0],
        src_port=source[1],
        dst_ip=destination[0],
        dst_port=destination[1],
        tls_version=fingerprints.version_label(version) if version is not None else None,
        sni=client.server_name() if client is not None else None,
        ja3=fingerprints.ja3(client) if client is not None else None,
        ja3s=fingerprints.ja3s(server) if server is not None else None,
        ja4=fingerprints.ja4(client) if client is not None else None,
        ja4s=fingerprints.ja4s(server) if server is not None else None,
        ja4x=ja4x_value,
        duplicate_extensions=duplicate_extensions,
        unknown_extensions=unknown_extensions,
        grease_extensions=grease_extensions,
        grease_ciphers=grease_ciphers,
        grease_groups=grease_groups,
        supported_groups=supported_groups,
        signature_algorithms=signature_algorithms,
        supported_versions=supported_versions,
        grease_versions=grease_versions,
        renegotiation=renegotiation,
        early_data=early_data,
        post_handshake_auth=post_handshake_auth,
        ech=ech,
        ja4_o=ja4_o_value,
        alpn=alpn,
        session_ticket_size=ticket,
        syn_to_client_hello_ms=syn_to_hello,
    )


@dataclass(frozen=True)
class Analysis:
    """TLS flows of a capture, plus the warnings raised while reading it."""

    flows: list[Flow]
    warnings: tuple[str, ...] = ()


def flows_from_packets(
    packets: list[pcap.Packet], known: list[KnownHash] | None = None
) -> list[Flow]:
    """Build the TLS flows of a packet list, in order of first appearance."""
    connections: dict[tuple[Endpoint, Endpoint], _Connection] = {}
    for packet in packets:
        segment = frames.decode_any(packet)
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
        if flow is None:
            continue
        if known:
            flow.matches = find_matches(
                known, ja3=flow.ja3, ja3s=flow.ja3s, ja4=flow.ja4, ja4s=flow.ja4s
            )
        flows.append(flow)
    return flows


def _key(segment: frames.Segment) -> tuple[Endpoint, Endpoint]:
    first: Endpoint = (segment.src_ip, segment.src_port)
    second: Endpoint = (segment.dst_ip, segment.dst_port)
    return (first, second) if first <= second else (second, first)


def analyse(path: str | Path, known: list[KnownHash] | None = None) -> Analysis:
    """Read ``path`` and return its TLS flows with the reader warnings."""
    capture = pcap.read_capture(path)
    return Analysis(
        flows=flows_from_packets(capture.packets, known),
        warnings=capture.warnings,
    )


def analyse_pcap(path: str | Path, known: list[KnownHash] | None = None) -> list[Flow]:
    """Read ``path`` and return its TLS flows, with matches when ``known`` is given."""
    return analyse(path, known).flows
