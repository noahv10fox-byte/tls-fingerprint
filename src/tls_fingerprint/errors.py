"""Exceptions that the CLI turns into clean error messages."""

from __future__ import annotations


class TlsFingerprintError(Exception):
    """Base class for every expected error. The CLI prints it and exits 2."""


class PcapError(TlsFingerprintError):
    """The pcap file cannot be read or is corrupt."""


class TlsParseError(TlsFingerprintError):
    """A TLS message is malformed."""


class HashFileError(TlsFingerprintError):
    """The known-hashes file cannot be read or is invalid."""
