"""JA3, JA3S and JA4 fingerprints.

JA3 / JA3S follow the Salesforce definition: an MD5 over the legacy version,
the cipher list, the extension list and, for JA3, the curves and point formats.
JA4 follows the FoxIO definition: one readable prefix and two truncated
SHA-256 hashes over sorted lists.
"""

from __future__ import annotations

import hashlib

from .tls import ClientHello, Hello, ServerHello, is_grease

_VERSION_CODES: dict[int, str] = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0002: "s2",
    0xFEFF: "d1",
    0xFEFD: "d2",
    0xFEFC: "d3",
}

_VERSION_NAMES: dict[int, str] = {
    0x0304: "TLS 1.3",
    0x0303: "TLS 1.2",
    0x0302: "TLS 1.1",
    0x0301: "TLS 1.0",
    0x0300: "SSL 3.0",
    0x0002: "SSL 2.0",
    0xFEFF: "DTLS 1.0",
    0xFEFD: "DTLS 1.2",
    0xFEFC: "DTLS 1.3",
}

EMPTY_JA4_HASH = "000000000000"


def version_label(version: int) -> str:
    """Human-readable name for a TLS version number."""
    return _VERSION_NAMES.get(version, f"unknown (0x{version:04x})")


def _md5(text: str) -> str:
    return hashlib.md5(text.encode("ascii"), usedforsecurity=False).hexdigest()


def _decimal(values: tuple[int, ...]) -> str:
    return ",".join(str(value) for value in values)


def ja3_string(hello: ClientHello) -> str:
    """The string that JA3 hashes: version,ciphers,extensions,curves,formats."""
    ciphers = [value for value in hello.ciphers if not is_grease(value)]
    extensions = [value for value in hello.extension_types if not is_grease(value)]
    curves = [value for value in hello.supported_groups() if not is_grease(value)]
    formats = list(hello.point_formats())
    return "-".join(
        [
            str(hello.legacy_version),
            _decimal(tuple(ciphers)),
            _decimal(tuple(extensions)),
            _decimal(tuple(curves)),
            _decimal(tuple(formats)),
        ]
    )


def ja3(hello: ClientHello) -> str:
    """JA3 fingerprint of a ClientHello."""
    return _md5(ja3_string(hello))


def ja3s_string(hello: ServerHello) -> str:
    """The string that JA3S hashes: version,cipher,extensions."""
    return "-".join(
        [
            str(hello.legacy_version),
            str(hello.cipher),
            _decimal(hello.extension_types),
        ]
    )


def ja3s(hello: ServerHello) -> str:
    """JA3S fingerprint of a ServerHello."""
    return _md5(ja3s_string(hello))


def _sha256_prefix(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


def _hex_pair(value: int) -> str:
    return f"{value:04x}"


def ja4_a(hello: ClientHello) -> str:
    """Readable part: protocol, version, SNI flag, counts and ALPN code."""
    version = _VERSION_CODES.get(hello.negotiated_version(), "00")
    sni = "d" if hello.server_name() is not None else "i"
    ciphers = sum(1 for value in hello.ciphers if not is_grease(value))
    extensions = sum(1 for value in hello.extension_types if not is_grease(value))
    return f"t{version}{sni}{min(ciphers, 99):02d}{min(extensions, 99):02d}{_alpn_code(hello)}"


def ja4_b(hello: ClientHello) -> str:
    """Truncated SHA-256 of the sorted, GREASE-free cipher list."""
    values = sorted(_hex_pair(value) for value in hello.ciphers if not is_grease(value))
    if not values:
        return EMPTY_JA4_HASH
    return _sha256_prefix(",".join(values))


def ja4_c(hello: ClientHello) -> str:
    """Truncated SHA-256 of the sorted extensions plus the signature algorithms."""
    extensions = sorted(
        _hex_pair(value)
        for value in hello.extension_types
        if not is_grease(value) and value not in (0x0000, 0x0010)
    )
    if not extensions:
        return EMPTY_JA4_HASH
    text = ",".join(extensions)
    signature_algorithms = [
        _hex_pair(value) for value in hello.signature_algorithms() if not is_grease(value)
    ]
    if signature_algorithms:
        text += "_" + ",".join(signature_algorithms)
    return _sha256_prefix(text)


def ja4(hello: ClientHello) -> str:
    """Full JA4 fingerprint of a ClientHello."""
    return f"{ja4_a(hello)}_{ja4_b(hello)}_{ja4_c(hello)}"


def ja4_o(hello: ClientHello) -> str:
    """JA4 in original order: ciphers and extensions as they appear."""
    a = ja4_a(hello)
    cipher_values = [_hex_pair(value) for value in hello.ciphers if not is_grease(value)]
    b = EMPTY_JA4_HASH if not cipher_values else _sha256_prefix(",".join(cipher_values))
    extension_values = [
        _hex_pair(value)
        for value in hello.extension_types
        if not is_grease(value) and value not in (0x0000, 0x0010)
    ]
    if not extension_values:
        c = EMPTY_JA4_HASH
    else:
        text = ",".join(extension_values)
        signature_algorithms = [
            _hex_pair(value) for value in hello.signature_algorithms() if not is_grease(value)
        ]
        if signature_algorithms:
            text += "_" + ",".join(signature_algorithms)
        c = _sha256_prefix(text)
    return f"{a}_{b}_{c}"


def ja4s(hello: ServerHello) -> str:
    """Full JA4S fingerprint of a ServerHello."""
    version = _VERSION_CODES.get(hello.negotiated_version(), "00")
    extensions = [value for value in hello.extension_types if not is_grease(value)]
    ext_count = min(len(extensions), 99)
    alpn = _alpn_code(hello)
    cipher = f"{hello.cipher:04x}"
    if not extensions:
        ext_hash = EMPTY_JA4_HASH
    else:
        ext_hash = _sha256_prefix(",".join(f"{value:04x}" for value in extensions))
    return f"t{version}{ext_count:02d}{alpn}_{cipher}_{ext_hash}"


def _is_ascii_alnum(byte: int) -> bool:
    return 0x30 <= byte <= 0x39 or 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A


def _alpn_code(hello: Hello) -> str:
    values = hello.alpn_protocols()
    if not values or not values[0]:
        return "00"
    first_value = values[0]
    if _is_ascii_alnum(first_value[0]) and _is_ascii_alnum(first_value[-1]):
        return chr(first_value[0]) + chr(first_value[-1])
    raw = first_value.hex()
    return raw[0] + raw[-1]
