"""Build the test corpus of tiny captures by hand.

Every byte is written here: no scapy, no captured traffic. Frames are valid
Ethernet / IPv4 / TCP with correct checksums, so Wireshark reads them the same
way the parser does. Both pcap and pcapng files are produced.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Sequence

CLIENT_IP = "10.0.0.10"
SERVER_IP = "10.0.0.20"
CLIENT_PORT = 50000
SERVER_PORT = 443

CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")

HANDSHAKE = 22
APP_DATA = 23

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_ACK = 0x10
TCP_PSH_ACK = 0x18


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def _u24(value: int) -> bytes:
    return value.to_bytes(3, "big")


def ext_raw(ext_type: int, data: bytes = b"") -> tuple[int, bytes]:
    return (ext_type, data)


def ext_sni(host: str) -> tuple[int, bytes]:
    name = host.encode("ascii")
    entry = b"\x00" + _u16(len(name)) + name
    return (0x0000, _u16(len(entry)) + entry)


def ext_supported_groups(groups: Sequence[int]) -> tuple[int, bytes]:
    body = b"".join(_u16(value) for value in groups)
    return (0x000A, _u16(len(body)) + body)


def ext_point_formats(formats: Sequence[int]) -> tuple[int, bytes]:
    return (0x000B, bytes([len(formats), *formats]))


def ext_signature_algorithms(algorithms: Sequence[int]) -> tuple[int, bytes]:
    body = b"".join(_u16(value) for value in algorithms)
    return (0x000D, _u16(len(body)) + body)


def ext_alpn(protocols: Sequence[str]) -> tuple[int, bytes]:
    body = b"".join(bytes([len(value)]) + value.encode("ascii") for value in protocols)
    return (0x0010, _u16(len(body)) + body)


def ext_session_ticket(ticket: bytes = b"") -> tuple[int, bytes]:
    return (0x0023, ticket)


def ext_supported_versions(versions: Sequence[int]) -> tuple[int, bytes]:
    body = b"".join(_u16(value) for value in versions)
    return (0x002B, bytes([len(body)]) + body)


def _extensions_block(extensions: Iterable[tuple[int, bytes]]) -> bytes:
    body = b"".join(_u16(ext_type) + _u16(len(data)) + data for ext_type, data in extensions)
    return _u16(len(body)) + body


def tls_record(payload: bytes, content_type: int = HANDSHAKE, version: int = 0x0301) -> bytes:
    return bytes([content_type]) + _u16(version) + _u16(len(payload)) + payload


def client_hello(
    *,
    ciphers: Sequence[int],
    extensions: Iterable[tuple[int, bytes]],
    legacy_version: int = 0x0303,
    session_id: bytes = b"\x11" * 32,
    compression: bytes = b"\x00",
    random: bytes = b"\x22" * 32,
    record_version: int = 0x0301,
) -> bytes:
    """One ClientHello inside one TLS handshake record."""
    body = (
        _u16(legacy_version)
        + random
        + bytes([len(session_id)])
        + session_id
        + _u16(2 * len(ciphers))
        + b"".join(_u16(value) for value in ciphers)
        + bytes([len(compression)])
        + compression
        + _extensions_block(extensions)
    )
    handshake = b"\x01" + _u24(len(body)) + body
    return tls_record(handshake, version=record_version)


def server_hello(
    *,
    cipher: int = 0x1301,
    extensions: Iterable[tuple[int, bytes]],
    legacy_version: int = 0x0303,
    session_id: bytes = b"\x11" * 32,
    random: bytes = b"\x33" * 32,
    record_version: int = 0x0303,
) -> bytes:
    """One ServerHello inside one TLS handshake record."""
    body = (
        _u16(legacy_version)
        + random
        + bytes([len(session_id)])
        + session_id
        + _u16(cipher)
        + b"\x00"
        + _extensions_block(extensions)
    )
    handshake = b"\x02" + _u24(len(body)) + body
    return tls_record(handshake, version=record_version)


def new_session_ticket(ticket: bytes, lifetime: int = 7200) -> bytes:
    """One TLS 1.2 NewSessionTicket message inside a handshake record."""
    body = struct.pack("!IH", lifetime, len(ticket)) + ticket
    return tls_record(b"\x04" + _u24(len(body)) + body)


def ipv4_tcp_packet(
    *,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    payload: bytes,
    ip_id: int = 1,
    flags: int = TCP_PSH_ACK,
    tcp_options: bytes = b"",
) -> bytes:
    """One IPv4 packet with a TCP segment."""
    options = tcp_options + b"\x00" * (-len(tcp_options) % 4)
    data_offset = (20 + len(options)) // 4
    tcp_header = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq,
            0,  # acknowledgement number
            data_offset << 4,
            flags,
            65535,
            0,
            0,
        )
        + options
    )
    src_bytes = bytes(int(part) for part in src_ip.split("."))
    dst_bytes = bytes(int(part) for part in dst_ip.split("."))
    total_len = 20 + len(tcp_header) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,  # do not fragment
        64,
        6,  # TCP
        0,
        src_bytes,
        dst_bytes,
    )
    ip_header = ip_header[:10] + struct.pack("!H", checksum(ip_header)) + ip_header[12:]

    pseudo = src_bytes + dst_bytes + struct.pack("!BBH", 0, 6, len(tcp_header) + len(payload))
    tcp_checksum = checksum(pseudo + tcp_header + payload)
    tcp_header = tcp_header[:16] + struct.pack("!H", tcp_checksum) + tcp_header[18:]

    return ip_header + tcp_header + payload


def ethernet_frame(packet: bytes) -> bytes:
    """Wrap an IP packet in an Ethernet frame (client -> server addresses)."""
    return SERVER_MAC + CLIENT_MAC + b"\x08\x00" + packet


def client_frame(
    payload: bytes,
    *,
    seq: int = 1_000,
    ip_id: int = 1,
    src_port: int = CLIENT_PORT,
    dst_port: int = SERVER_PORT,
    flags: int = TCP_PSH_ACK,
    tcp_options: bytes = b"",
) -> bytes:
    return ethernet_frame(
        ipv4_tcp_packet(
            src_ip=CLIENT_IP,
            dst_ip=SERVER_IP,
            src_port=src_port,
            dst_port=dst_port,
            seq=seq,
            payload=payload,
            ip_id=ip_id,
            flags=flags,
            tcp_options=tcp_options,
        )
    )


def server_frame(
    payload: bytes,
    *,
    seq: int = 5_000,
    ip_id: int = 2,
    src_port: int = SERVER_PORT,
    dst_port: int = CLIENT_PORT,
    flags: int = TCP_PSH_ACK,
    tcp_options: bytes = b"",
) -> bytes:
    return ethernet_frame(
        ipv4_tcp_packet(
            src_ip=SERVER_IP,
            dst_ip=CLIENT_IP,
            src_port=src_port,
            dst_port=dst_port,
            seq=seq,
            payload=payload,
            ip_id=ip_id,
            flags=flags,
            tcp_options=tcp_options,
        )
    )


def _write_timestamp(out: bytearray, endian: str, timestamp: float, length: int) -> None:
    seconds = int(timestamp)
    micros = round((timestamp - seconds) * 1_000_000)
    if micros >= 1_000_000:
        seconds += 1
        micros -= 1_000_000
    out += struct.pack(endian + "II", seconds, micros)
    out += struct.pack(endian + "II", length, length)


def pcap_file(
    frames: Sequence[bytes],
    *,
    big_endian: bool = False,
    linktype: int = 1,
    timestamps: Sequence[float] | None = None,
) -> bytes:
    """Serialise frames as a classic libpcap file."""
    endian = ">" if big_endian else "<"
    header = struct.pack(
        endian + "IHHiIII",
        0xA1B2C3D4,
        2,
        4,
        0,
        0,
        65535,
        linktype,
    )
    out = bytearray(header)
    for index, frame in enumerate(frames):
        timestamp = 1_700_000_000 + index if timestamps is None else timestamps[index]
        _write_timestamp(out, endian, timestamp, len(frame))
        out += frame
    return bytes(out)


def pcapng_block(block_type: int, body: bytes, *, endian: str = "<") -> bytes:
    """One pcapng block with its total length at both ends."""
    padding = -len(body) % 4
    total = 12 + len(body) + padding
    return (
        struct.pack(endian + "II", block_type, total)
        + body
        + b"\x00" * padding
        + struct.pack(endian + "I", total)
    )


def pcapng_file(frames: Sequence[bytes], *, linktype: int = 1) -> bytes:
    """Serialise frames as a pcapng file: one section, one interface, one EPB each."""
    section = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    out = bytearray(pcapng_block(0x0A0D0D0A, section))
    options = struct.pack("<HHB3x", 9, 1, 6)  # if_tsresol: 10^-6 seconds
    out += pcapng_block(1, struct.pack("<HHI", linktype, 0, 65535) + options)
    for index, frame in enumerate(frames):
        ticks = (1_700_000_000 + index) * 1_000_000
        body = (
            struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame))
            + frame
        )
        out += pcapng_block(6, body)
    return bytes(out)


def standard_ciphers() -> list[int]:
    return [
        0x0A0A,  # GREASE, must be ignored
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]


def standard_client_hello() -> bytes:
    """A modern-looking ClientHello with SNI, ALPN, GREASE and TLS 1.3."""
    return client_hello(
        ciphers=standard_ciphers(),
        extensions=[
            ext_raw(0x1A1A),  # GREASE extension
            ext_sni("example.com"),
            ext_supported_groups([0x2A2A, 0x001D, 0x0017, 0x0018]),
            ext_point_formats([0]),
            ext_signature_algorithms([0x0403, 0x0804, 0x0401]),
            ext_alpn(["h2", "http/1.1"]),
            ext_raw(0x0017),  # extended_master_secret
            ext_session_ticket(),
            ext_supported_versions([0x0304, 0x0303]),
            ext_raw(0x0033, _u16(2) + _u16(0x001D) + _u16(32) + b"\x44" * 32),  # key_share
            ext_raw(0xFF01, b"\x00"),  # renegotiation_info
        ],
    )


def standard_server_hello() -> bytes:
    return server_hello(
        cipher=0x1301,
        extensions=[
            ext_supported_versions([0x0304]),
            ext_raw(0x0033, _u16(0x001D) + _u16(32) + b"\x55" * 32),
        ],
    )


def build_all() -> dict[str, bytes]:
    """Every corpus file, keyed by file name."""
    client = standard_client_hello()

    no_sni = client_hello(
        ciphers=[0x0A0A, 0xC02F, 0xC030, 0xC02B, 0xC02C, 0x009C, 0x009D, 0x002F, 0x0035],
        extensions=[
            ext_raw(0x4469),  # unknown/rare extension
            ext_supported_groups([0x1A1A, 0x0017, 0x0018, 0x0019]),
            ext_point_formats([0, 1]),
            ext_signature_algorithms([0x0401, 0x0501, 0x0601]),
            ext_raw(0x0015, b"\x00" * 16),  # padding
            ext_raw(0x5A5A),  # GREASE
            ext_raw(0xFF01, b"\x00"),
        ],
    )

    split_at = 60
    first_half = client[:split_at]
    second_half = client[split_at:]

    thirds = (client[:40], client[40:100], client[100:])
    third_offsets = (1_000, 1_040, 1_100)

    ticket = bytes.fromhex("5e" * 48)
    tls12_server = server_hello(
        cipher=0xC02F,
        extensions=[ext_alpn(["h2"])],
    )
    session_ticket_flow = [
        client_frame(client),
        server_frame(tls12_server),
        server_frame(
            new_session_ticket(ticket),
            seq=5_000 + len(tls12_server),
            ip_id=3,
        ),
    ]

    truncated = pcap_file([client_frame(client)])[:-40]

    return {
        "clienthello_sni.pcap": pcap_file([client_frame(client)]),
        "clienthello_no_sni.pcap": pcap_file([client_frame(no_sni)]),
        "serverhello.pcap": pcap_file([server_frame(standard_server_hello())]),
        "client_server.pcap": pcap_file(
            [client_frame(client), server_frame(standard_server_hello())]
        ),
        "clienthello_split.pcap": pcap_file(
            [
                client_frame(first_half, seq=1_000),
                client_frame(second_half, seq=1_000 + len(first_half), ip_id=3),
            ]
        ),
        "clienthello_out_of_order.pcap": pcap_file(
            [
                client_frame(thirds[2], seq=third_offsets[2], ip_id=4),
                client_frame(thirds[0], seq=third_offsets[0], ip_id=2),
                client_frame(thirds[1], seq=third_offsets[1], ip_id=3),
            ]
        ),
        "syn_then_clienthello.pcap": pcap_file(
            [
                client_frame(b"", seq=999, flags=TCP_SYN, ip_id=1),
                client_frame(client, seq=1_000, ip_id=2),
            ],
            timestamps=[1_700_000_000.100, 1_700_000_000.350],
        ),
        "tcp_options.pcap": pcap_file(
            [
                client_frame(
                    first_half,
                    seq=1_000,
                    tcp_options=b"\x01\x01\x08\x0a" + b"\x00" * 8,  # NOP, NOP, timestamps
                ),
                client_frame(second_half, seq=1_000 + len(first_half), ip_id=3),
            ]
        ),
        "two_connections.pcap": pcap_file(
            [
                client_frame(client, src_port=50_000, ip_id=1),
                client_frame(client, src_port=50_001, ip_id=2),
            ]
        ),
        "session_ticket.pcap": pcap_file(session_ticket_flow),
        "pcapng_minimal.pcapng": pcapng_file([client_frame(client)]),
        "big_endian.pcap": pcap_file([client_frame(client)], big_endian=True),
        "truncated.pcap": truncated,
        "empty.pcap": b"",
        "http_only.pcap": pcap_file(
            [
                client_frame(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
                server_frame(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            ]
        ),
    }
