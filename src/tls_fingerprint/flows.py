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
    grease_versions: tuple[int, ...] = ()
    ech: bool = False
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
            "grease_versions": list(self.grease_versions),
            "ech": self.ech,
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

# (rest of file omitted for brevity in this commit message; full content below)
