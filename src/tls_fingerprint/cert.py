"""Parse X.509 certificates from a TLS handshake and compute JA4X."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

HANDSHAKE_CERTIFICATE = 11


def certificate_chain(data: bytes) -> list[bytes]:
    """Return the DER certificates of the first TLS Certificate message in ``data``."""
    offset = 0
    length = len(data)
    while offset + 5 <= length:
        if data[offset] != 22:  # content type: handshake
            break
        record_len = int.from_bytes(data[offset + 3 : offset + 5], "big")
        end = offset + 5 + record_len
        if end > length:
            return []
        body = data[offset + 5 : end]
        chain = _certificates_in_record(body)
        if chain is not None:
            return chain
        offset = end
    return []


def _certificates_in_record(body: bytes) -> list[bytes] | None:
    pos = 0
    n = len(body)
    while pos + 4 <= n:
        msg_type = body[pos]
        msg_len = int.from_bytes(body[pos + 1 : pos + 4], "big")
        if pos + 4 + msg_len > n:
            return None
        message = body[pos + 4 : pos + 4 + msg_len]
        if msg_type == HANDSHAKE_CERTIFICATE:
            return _parse_certificate_list(message)
        pos += 4 + msg_len
    return None


def _parse_certificate_list(message: bytes) -> list[bytes]:
    if len(message) < 3:
        return []
    pos = 0
    certs_len = int.from_bytes(message[pos : pos + 3], "big")
    pos += 3
    stop = min(len(message), pos + certs_len)
    chain: list[bytes] = []
    while pos + 3 <= stop:
        cert_len = int.from_bytes(message[pos : pos + 3], "big")
        pos += 3
        if pos + cert_len > stop:
            break
        chain.append(message[pos : pos + cert_len])
        pos += cert_len
        if pos >= stop:
            break
        before = pos
        # TLS 1.2 has no per-certificate extensions; TLS 1.3 does.
        if pos + 3 <= stop:
            next_cert_len = int.from_bytes(message[pos : pos + 3], "big")
            if pos + 3 + next_cert_len <= stop:
                continue
        if pos + 2 <= stop:
            ext_len = int.from_bytes(message[pos : pos + 2], "big")
            if pos + 2 + ext_len <= stop:
                pos += 2 + ext_len
        if pos == before:
            break
    return chain


def ja4x(cert_der: bytes) -> str | None:
    """Compute the JA4X fingerprint of one DER certificate, or None on failure."""
    try:
        issuer_oids, subject_oids, extension_oids = _extract(cert_der)
    except (ValueError, IndexError):
        return None
    return (
        _hash_oids(issuer_oids) + "_" + _hash_oids(subject_oids) + "_" + _hash_oids(extension_oids)
    )


def _hash_oids(oids: Sequence[str]) -> str:
    text = ",".join(oids)
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


def _extract(cert_der: bytes) -> tuple[list[str], list[str], list[str]]:
    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    outer_tag, outer_value, _ = _read_tlv(cert_der, 0)
    if outer_tag != 0x30:
        raise ValueError("not a certificate")
    tbs_tag, tbs_value, _ = _read_tlv(outer_value, 0)
    if tbs_tag != 0x30:
        raise ValueError("bad tbsCertificate")

    pos = 0
    # version [0] EXPLICIT (optional)
    tag, _value, pos = _read_tlv(tbs_value, pos)
    if tag == 0xA0:
        tag, _value, pos = _read_tlv(tbs_value, pos)
    # serialNumber already consumed; skip value already read
    # signature
    tag, _value, pos = _read_tlv(tbs_value, pos)
    # issuer Name
    # issuer Name
    tag, issuer_value, pos = _read_tlv(tbs_value, pos)
    issuer_oids = _name_oids(issuer_value)
    # validity
    tag, _value, pos = _read_tlv(tbs_value, pos)
    # subject Name
    tag, subject_value, pos = _read_tlv(tbs_value, pos)
    subject_oids = _name_oids(subject_value)
    # subjectPublicKeyInfo
    tag, _value, pos = _read_tlv(tbs_value, pos)

    extension_oids: list[str] = []
    while pos < len(tbs_value):
        tag, value, pos = _read_tlv(tbs_value, pos)
        if tag == 0xA3:  # extensions [3] EXPLICIT
            extension_oids = _extension_oids(value)
            break
    return issuer_oids, subject_oids, extension_oids


def _name_oids(name_value: bytes) -> list[str]:
    # name_value is the content of a Name SEQUENCE.
    oids: list[str] = []
    pos = 0
    while pos < len(name_value):
        _set_tag, set_value, pos = _read_tlv(name_value, pos)
        q = 0
        while q < len(set_value):
            _seq_tag, seq_value, q = _read_tlv(set_value, q)
            oid_tag, oid_value, _ = _read_tlv(seq_value, 0)
            if oid_tag == 0x06:
                oids.append(_decode_oid(oid_value))
    return oids


def _extension_oids(extensions_value: bytes) -> list[str]:
    # extensions_value is the content of [3] EXPLICIT, which wraps a SEQUENCE.
    pos = 0
    if pos >= len(extensions_value):
        return []
    _seq_tag, seq_value, _ = _read_tlv(extensions_value, pos)
    oids: list[str] = []
    q = 0
    while q < len(seq_value):
        _ext_tag, ext_value, q = _read_tlv(seq_value, q)
        oid_tag, oid_value, _ = _read_tlv(ext_value, 0)
        if oid_tag == 0x06:
            oids.append(_decode_oid(oid_value))
    return oids


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("truncated TLV")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("truncated length")
    first = data[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or pos + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    else:
        length = first
    if pos + length > len(data):
        raise ValueError("truncated value")
    value = data[pos : pos + length]
    pos += length
    return tag, value, pos


def _decode_oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(str(value))
            value = 0
    return ".".join(parts)
